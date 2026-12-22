// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/banner"
	pshieldbus "github.com/zentic-software/pshield/internal/dbus"
	"github.com/zentic-software/pshield/internal/debuglog"
	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/workspace"
)

// pickFreeLoopbackPort returns a TCP port that was free on 127.0.0.1 at the
// moment of the call. There is a small race window between close and the
// caller's bind, but the port is in the ephemeral range and rarely contended.
func pickFreeLoopbackPort() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close() //nolint:errcheck
	addr := l.Addr().(*net.TCPAddr)
	return strconv.Itoa(addr.Port), nil
}

// entrypointSpec reports the executable name to resolve on the host PATH and
// the fixed argument prefix to place ahead of the user's toolArgs. When the
// profile sets `entrypoint`, its first element is the executable and the rest
// is the prefix (e.g. entrypoint: [bash, -c, SCRIPT, nvm] execs bash with a
// fixed script and forwards the user's args as bash positional parameters).
// Otherwise the profile's own name is the executable and there is no prefix.
func entrypointSpec(cfg *policy.Config, toolName string) (name string, prefix []string) {
	if len(cfg.Entrypoint) > 0 {
		return cfg.Entrypoint[0], cfg.Entrypoint[1:]
	}
	return toolName, nil
}

// pinPWD sets $PWD to the working directory. pwd.allow and pwd.deny are
// checked against os.Getwd(), but "$PWD" in a profile, workspace config, or
// hook is expanded from the variable, which a desktop launcher, a systemd
// unit, or a script can leave naming another directory: that one would be
// mounted read-write without ever being checked. os.Getwd() returns $PWD
// itself when it names the working directory, so a path through a symlink
// is kept.
func pinPWD() error {
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}
	return os.Setenv("PWD", cwd)
}

// runSandbox contains the main sandbox launch logic. It is separated from
// Main so that deferred cleanup (token removal, port-forwarding teardown,
// D-Bus proxy shutdown, etc.) executes before the process exits.
//
// A matched workspace command rule may carry hooks (workspace.Hooks): once
// approved, the pre hooks run after every check that can fail without side
// effects and before anything of the run exists, and the post hooks run from
// a defer registered right after them, so on every return and after every
// other defer (the token, lease, and forwards are gone by then).
func runSandbox(profile string, d Defaults, quiet bool, toolArgs []string) (rc int) {
	if err := pinPWD(); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}
	cfg, toolName, profilePath, err := policy.LoadProfile(d.ConfigDir, d.ShareDir, profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: load policy for %q: %v\n", profile, err)
		return 1
	}

	defaults, err := policy.LoadDefaults(d.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: load defaults: %v\n", err)
		return 1
	}

	// Resolve workspace (per-project overrides): walk up cwd looking for a
	// registered workspace root. If found, replace-apply its overrides;
	// otherwise warn if a ./.pshield/config.yaml exists but is not registered.
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: get working directory: %v\n", err)
		return 1
	}
	wsRoot := workspace.FindRoot(cwd, defaults.Workspaces)
	commandRule := ""                   // the commands[].match pattern that selected a rule, if any
	var hookRule *workspace.CommandRule // the matched rule, if it has hooks
	var layers []*workspace.Config
	if wsRoot != "" {
		// Only real directories can be pinned in place (see
		// sandbox.Options.Protected); a symlink in a registered path stays
		// swappable by any sandbox that can write the directory holding it.
		// workspace add stores the real path, so only older registrations
		// trip this.
		if real := sandbox.ProtectedDir(wsRoot); real != wsRoot {
			fmt.Fprintf(os.Stderr, "pshield: warning: registered workspace %q resolves to %q; a symlink in a workspace path can be repointed by a sandboxed tool\n", wsRoot, real)
			fmt.Fprintf(os.Stderr, "  re-register it: sudo pshield workspace remove %s && sudo pshield workspace add %s\n", wsRoot, real)
		}
		wsCfg, err := workspace.LoadConfig(wsRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
			return 1
		}
		// {project_root} in a mount resolves to wsRoot before anything else
		// looks at the paths, so the .pshield guard, Apply, and the pwd.deny
		// check below all see the real location.
		wsCfg.ResolveProjectRoot(wsRoot)
		// Reject any per-project filesystem mount that targets the workspace's
		// own .pshield directory, which must stay read-only so the config that
		// governs this run cannot remount itself writable.
		if err := wsCfg.CheckFilesystemMounts(wsRoot, sandbox.ExpandPath); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
			return 1
		}
		// The workspace-wide sections apply first, then the first command
		// rule matching what the user typed (profile name + toolArgs, before
		// forced args and the entrypoint prefix) is layered on top.
		layers = []*workspace.Config{wsCfg}
		if rule, pattern := wsCfg.MatchRule(toolName, toolArgs); rule != nil {
			layers = append(layers, rule.Overrides())
			commandRule = pattern
			if rule.HasHooks() {
				hookRule = rule
			}
		}
		for _, l := range layers {
			l.Apply(cfg)
		}
		if err := workspace.EnsureDir(wsRoot); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
			return 1
		}
	} else if workspace.HasConfig(cwd) {
		fmt.Fprintln(os.Stderr, "pshield: warning: ./.pshield/ holds a workspace config but this project is not a registered workspace; its overrides are ignored")
		fmt.Fprintln(os.Stderr, "  register with: sudo pshield workspace add")
	}

	// {project_root} and {project_root|$PWD} in the profile's (and the
	// workspace's) mounts and values, before any path is expanded or checked.
	// A project mount already inside the writable working directory needs no
	// bind of its own, and gets none (see DropCoveredProjectMounts).
	for _, n := range policy.ResolveProjectPaths(cfg, wsRoot, cwd) {
		if !quiet {
			banner.Warning(n)
		}
	}
	sandbox.DropCoveredProjectMounts(cfg)

	if err := policy.CheckPortOverlap(cfg.ForwardSandboxToHost, cfg.ForwardHostToSandbox); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}

	// Content mounts (filesystem.ro entries with content:) are not host
	// binds: take them out of the mount list now, so every mount check and
	// helper below sees only real binds. Their prepend/append sources are
	// checked separately, and the rendered files are bound last.
	// proxy_tools (profile, includes, workspace) contribute their generated
	// files now that the list is final.
	if err := policy.ApplyProxyTools(cfg, d.ConfigDir, d.ShareDir); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}
	contentEntries := sandbox.SplitContentMounts(cfg)

	// share: [net] disables pshield's network enforcement. It can only be
	// introduced via a registered workspace (tool YAML profiles cannot set
	// it). When active, the bridge is not launched by default, and port
	// forwarding becomes redundant — the tool's 127.0.0.1 already IS the
	// host's loopback — so we skip the forwarding setup rather than
	// failing. network.keep_proxy_env_on_share_net keeps the bridge running
	// for HTTP_PROXY-respecting tools.
	netShared := false
	for _, ns := range cfg.Share {
		if ns == "net" {
			netShared = true
			break
		}
	}
	keepProxyEnv := netShared && cfg.Network.KeepProxyEnvOnShareNet
	bridgeSkipped := netShared && !keepProxyEnv
	if netShared && (len(cfg.ForwardSandboxToHost) > 0 || len(cfg.ForwardHostToSandbox) > 0) {
		// Drop the forwarding lists so downstream code doesn't try to
		// register relays for ports that are already cross-visible.
		cfg.ForwardSandboxToHost = nil
		cfg.ForwardHostToSandbox = nil
		if !quiet {
			banner.Warning("forward_sandbox_to_host / forward_host_to_sandbox skipped — share:[net] makes them redundant (tool loopback IS host loopback)")
		}
	}
	if !quiet {
		for _, ns := range cfg.Share {
			if ns == "pid" {
				banner.Warning("share: [pid] is set via workspace; the sandbox shares the host PID namespace and is not isolated from your other processes")
			}
		}
	}
	if netShared && !quiet {
		if keepProxyEnv {
			banner.Warning("share: [net] is set via workspace; HTTP_PROXY enforcement is preserved but tools that bypass the proxy env reach the host network directly")
		} else {
			banner.Warning("share: [net] is set via workspace; network enforcement is disabled for this run")
		}
	}

	bypass := cfg.IsSubcommandBypassed(toolArgs)

	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}

	proxySock := filepath.Join(runtimeDir, "pshield", "proxy.sock")
	tokenDir := filepath.Join(runtimeDir, "pshield", "tokens")

	// A bypassed run uses neither the working-directory policy nor the
	// service. Both checks come before any hook, so a run that cannot start
	// never runs one.
	if !bypass {
		// Validate $PWD against config.yaml pwd: section when the policy mounts the working directory.
		if sandbox.UsesCWD(cfg) {
			pwdCfg := &pwd.Config{Allow: defaults.Pwd.Allow, Deny: defaults.Pwd.Deny}
			if cerr := pwd.Check(pwdCfg, cwd); cerr != nil {
				fmt.Fprintf(os.Stderr, "pshield: %v\n", cerr)
				return 1
			}
		}

		// Proxy socket is only required when we will actually use it. When
		// share:[net] skips the bridge, pshield-service is not in the data
		// path, so a missing socket is not fatal. When keep_proxy_env_on_share_net
		// is set the bridge is back, so the socket is required again.
		if !bridgeSkipped {
			if _, err := os.Stat(proxySock); os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "pshield: proxy socket not found at %s\n", proxySock)
				fmt.Fprintln(os.Stderr, "  start pshield-service with: systemctl --user enable --now pshield-service")
				fmt.Fprintln(os.Stderr, "  if it does not start, see: systemctl --user status pshield-service")
				return 1
			}
		}
	}

	// Generated before the hooks, which are told the run's public ID; nothing
	// is written until the lease below.
	token, err := sandbox.NewToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: generate token: %v\n", err)
		return 1
	}

	var logClient *debuglog.Client
	if !bypass || hookRule != nil {
		logClient, _ = debuglog.Dial(runtimeDir, sandbox.LogRunID(token))
		if logClient != nil {
			defer logClient.Close()
		}
	}

	// The actions granted to this run, before any hook runs: an unapproved
	// one refuses the launch, like an unapproved hook.
	var actionNames, actionWarnings []string
	if len(layers) > 0 && !bypass {
		actionNames = workspace.EffectiveActions(layers...)
	}
	if len(actionNames) > 0 {
		var ok bool
		if actionWarnings, ok = checkActions(d.ConfigDir, defaults, layers[0], actionNames, wsRoot, logClient, toolName); !ok {
			return 1
		}
	}

	// The matched rule's hooks: check the approval and the locked files,
	// copy the checked bytes where no sandbox can reach them, run the pre
	// hooks, and schedule the post hooks.
	hasPostHooks := false
	snapDir := "" // the hook snapshot, if any
	if hookRule != nil {
		files, ok := checkHooks(defaults, hookRule, wsRoot, commandRule, logClient, toolName)
		if !ok {
			return 1
		}
		removeStaleHookSnapshots(runtimeDir)
		var snapTree string
		var serr error
		snapDir, snapTree, serr = writeHookSnapshot(runtimeDir, sandbox.RunID(token), files)
		if serr != nil {
			fmt.Fprintf(os.Stderr, "pshield: create hook snapshot dir: %v\n", serr)
			return 1
		}
		defer os.RemoveAll(snapDir) //nolint:errcheck
		hr := &hookRun{root: wsRoot, tool: toolName, rule: commandRule, runID: sandbox.LogRunID(token), snapshot: snapTree, quiet: quiet, log: logClient}
		if code, ok := hr.runPreHooks(hookRule.Hooks.Pre); !ok {
			return code
		}
		if post := hookRule.Hooks.Post; len(post) > 0 {
			hasPostHooks = true
			// Registered before every later defer, so it runs after them.
			defer func() { hr.runPostHooks(post, rc) }()
		}
	}

	// Environment overrides run after every Apply so the env_file gate sees
	// the final (profile + workspace) filesystem.rw/ro mount list, and after
	// the pre hooks, which may create an env_file. All env_file access
	// problems are non-fatal (warn + skip).
	for _, l := range layers {
		l.ApplyEnvironment(cfg, wsRoot, sandbox.ExpandPath, func(format string, args ...interface{}) {
			fmt.Fprintf(os.Stderr, "pshield: "+format+"\n", args...)
		})
	}

	// Bypass: run the real binary directly without any sandboxing.
	if bypass {
		if !quiet {
			banner.Bypass(toolName, toolArgs)
		}
		execName, execPrefix := entrypointSpec(cfg, toolName)
		hostPath, lookErr := exec.LookPath(execName)
		if lookErr != nil {
			fmt.Fprintf(os.Stderr, "pshield: %q not found in PATH — is it installed?\n", execName)
			return 1
		}
		// Through the path found, like a shell, so argv[0] is the name the
		// tool was called by.
		argv := append([]string{hostPath}, execPrefix...)
		argv = append(argv, toolArgs...)
		// Post hooks need pshield to outlive the program.
		if hasPostHooks {
			return runBypassed(hostPath, argv)
		}
		// exec runs no defers (and keeps this PID, so the stale sweep would
		// not take the snapshot either).
		if snapDir != "" {
			os.RemoveAll(snapDir) //nolint:errcheck
		}
		if execErr := syscall.Exec(hostPath, argv, os.Environ()); execErr != nil {
			fmt.Fprintf(os.Stderr, "pshield: exec %q: %v\n", hostPath, execErr)
			return 1
		}
	}

	// The lease names this process as the run's owner. pshield-service honours
	// the token only while it lives and, should this process be SIGKILLed
	// (no defers run), revokes the run and kills the sandbox. Written before
	// every other file of the run and, its defer being the first, removed last.
	self, err := sandbox.SelfProcID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: read own process identity: %v\n", err)
		return 1
	}
	lease := sandbox.Lease{Launcher: self}
	if err := sandbox.WriteLease(tokenDir, token, lease); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: register run: %v\n", err)
		return 1
	}
	defer sandbox.RemoveLease(tokenDir, token)
	// Every per-run path that is mounted into the sandbox is named by the run
	// ID, never the token: mount sources show in /proc/<pid>/mountinfo.
	runID := sandbox.RunID(token)
	filesDir := filepath.Join(runtimeDir, "pshield", "files", runID)
	defer os.RemoveAll(filesDir) //nolint:errcheck

	var ownPIDs []int // pshield's helper processes, not part of the sandbox

	// Write the resolved (post-include, post-workspace) network.allow list
	// next to the token so pshield-service applies the same allow list the
	// launcher computed. Without this, workspace overrides for
	// network.allow would be silently ignored by the proxy, which only sees
	// the on-disk YAML and has no workspace context. Written before the
	// token: LIFO defers ensure RemoveToken runs first at exit, so no
	// validated token can outlive its sidecar.
	//
	// Skipped when the bridge is also skipped (share:[net] without
	// keep_proxy_env_on_share_net). With the bridge active the token and
	// sidecar are required for pshield-service to validate the proxied
	// traffic.
	if !bridgeSkipped {
		if err := sandbox.WriteProfilePath(tokenDir, token, profilePath); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: register profile path: %v\n", err)
			return 1
		}
		defer sandbox.RemoveProfilePath(tokenDir, token)

		if err := sandbox.WriteNetworkPolicy(tokenDir, token, cfg.Network.Allow); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: register network policy: %v\n", err)
			return 1
		}
		defer sandbox.RemoveNetworkPolicy(tokenDir, token)

		if err := sandbox.WriteToken(tokenDir, token, toolName); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: register token: %v\n", err)
			return 1
		}
		defer sandbox.RemoveToken(tokenDir, token)
	}

	if !quiet {
		banner.Sandbox(toolName, profilePath, commandRule, sandbox.LogRunID(token), cfg.ForwardSandboxToHost, cfg.ForwardHostToSandbox, actionNames)
		for _, w := range actionWarnings {
			banner.Warning(w)
		}
	}

	if v := strings.ToLower(strings.TrimSpace(os.Getenv("PSHIELD_DEBUG"))); v == "true" || v == "1" {
		defaults.Debug = true
	}

	opts := sandbox.DefaultOptions(toolName, runtimeDir)
	if d.BridgeBinary != "" {
		opts.BridgeBinary = d.BridgeBinary
	}
	// With share:[net] + keep_proxy_env_on_share_net the bridge binds the
	// HOST's 127.0.0.1 (no netns boundary). Default port 3128 is the
	// canonical Squid port and collides with anything else on the host.
	// Pick an ephemeral free port to avoid the collision.
	if keepProxyEnv {
		port, perr := pickFreeLoopbackPort()
		if perr != nil {
			fmt.Fprintf(os.Stderr, "pshield: pick free port for shared-netns bridge: %v\n", perr)
			return 1
		}
		opts.ProxyPort = port
	}
	opts.RWAppend = defaults.Filesystem.RWAppend
	opts.ROAppend = defaults.Filesystem.ROAppend
	if wsRoot != "" {
		opts.ROAppend = append(opts.ROAppend, filepath.Join(wsRoot, workspace.ConfigDir))
	}
	// Defense-in-depth for exe_var shims: ro-bind the per-user shim dir read-only
	// in every sandbox so a tool with rw to an enclosing path (e.g. pip --user
	// writing ~/.local) cannot swap a shim symlink for a malicious target and
	// escape via the next exe_var invocation on the host. The shims are symlinks
	// to the root-owned pshield binary; the path is skipped silently if absent
	// (BuildBwrapArgs treats missing ro_append paths as no-ops). It is also in
	// opts.Protected, so protectMount pins it read-only again after any rw
	// mount that contains it.
	if shimDir := userShimDir(); shimDir != "" {
		opts.ROAppend = append(opts.ROAppend, shimDir)
		opts.Protected = append(opts.Protected, sandbox.Protected{Dir: sandbox.ProtectedDir(shimDir)})
	}
	// Every registered workspace's .pshield is protected in every sandbox,
	// not just the selected one's: a run in an enclosing directory (an outer
	// workspace, or any rw mount containing a registered root) could
	// otherwise rewrite, or rename aside and recreate, the config that
	// governs the next run inside it. BuildBwrapArgs pins and ro-binds each
	// one under whichever writable mount exposes it.
	for _, root := range defaults.Workspaces {
		opts.Protected = append(opts.Protected, sandbox.Protected{
			Dir:       sandbox.ProtectedDir(filepath.Join(root, workspace.ConfigDir)),
			Workspace: true,
		})
	}

	// Synthesize a minimal single-user /etc/passwd + /etc/group so tools that
	// resolve the current user via getpwuid(uid) (ssh-keygen, git, gpg, ...)
	// work inside the sandbox, which runs with the host uid but has no passwd
	// file under default-deny. Written to the run's files dir, removed on exit.
	// Best-effort: a write failure must not block the run, so warn and continue
	// without the files (BuildBwrapArgs skips the bind when the path is empty).
	if pwPath, grPath, ierr := sandbox.WriteIdentityFiles(filesDir, sandbox.CurrentIdentity()); ierr != nil {
		fmt.Fprintf(os.Stderr, "pshield: warning: synthetic passwd/group unavailable: %v\n", ierr)
	} else {
		opts.PasswdFile = pwPath
		opts.GroupFile = grPath
	}

	if len(cfg.ForwardSandboxToHost) > 0 {
		var busy map[int]bool
		if !quiet {
			busy = busyLoopbackPorts(tokenDir, cfg.ForwardSandboxToHost)
		}

		sandboxToHostDir := filepath.Join(runtimeDir, "pshield", "sandbox_to_host", runID)
		if err := os.MkdirAll(sandboxToHostDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: create sandbox_to_host dir: %v\n", err)
			return 1
		}
		defer os.RemoveAll(sandboxToHostDir) //nolint:errcheck

		sockPath := filepath.Join(sandboxToHostDir, "sandbox_to_host.sock")
		if err := sandbox.WriteSandboxToHost(tokenDir, token, sockPath, cfg.ForwardSandboxToHost); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: register sandbox_to_host: %v\n", err)
			return 1
		}
		defer sandbox.RemoveSandboxToHost(tokenDir, token)

		if !quiet {
			if runs, lerr := sandbox.ListSandboxToHost(tokenDir); lerr == nil {
				for _, w := range forwardWarnings(token, cfg.ForwardSandboxToHost, busy, runs) {
					banner.Warning(w)
				}
			}
		}

		opts.SandboxToHostDirOnHost = sandboxToHostDir
		opts.SandboxToHostDirInSandbox = "/run/pshield/sandbox_to_host"
	}

	if len(cfg.ForwardHostToSandbox) > 0 {
		hostToSandboxDir := filepath.Join(runtimeDir, "pshield", "host_to_sandbox", runID)
		if err := os.MkdirAll(hostToSandboxDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: create host_to_sandbox dir: %v\n", err)
			return 1
		}
		defer os.RemoveAll(hostToSandboxDir) //nolint:errcheck

		sockPath := filepath.Join(hostToSandboxDir, "host_to_sandbox.sock")
		if err := sandbox.WriteHostToSandbox(tokenDir, token, sockPath, cfg.ForwardHostToSandbox); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: register host_to_sandbox: %v\n", err)
			return 1
		}
		defer sandbox.RemoveHostToSandbox(tokenDir, token)

		opts.HostToSandboxDirOnHost = hostToSandboxDir
		opts.HostToSandboxDirInSandbox = "/run/pshield/host_to_sandbox"
		opts.HostToSandboxPorts = cfg.ForwardHostToSandbox
	}

	if logClient != nil {
		logClient.Start(toolName, profilePath)
	}

	if cfg.DBus != nil {
		var logFn pshieldbus.LogFunc
		if logClient != nil {
			logFn = func(bus, verdict, msg string) {
				if pshieldbus.Routine(verdict) && !defaults.Debug {
					return
				}
				logClient.DBusLog(toolName, bus, verdict, msg)
			}
		}
		dbusProxy, dbusErr := pshieldbus.Start(cfg.DBus, runtimeDir, logFn)
		if dbusErr == nil {
			ownPIDs = append(ownPIDs, dbusProxy.PIDs()...)
		}
		if dbusErr != nil {
			fmt.Fprintf(os.Stderr, "pshield: %v\n", dbusErr)
			return 1
		}
		defer dbusProxy.Stop()
		opts.DBusSessionSocket = dbusProxy.FilteredSessionSocket
		opts.DBusSystemSocket = dbusProxy.FilteredSystemSocket
	} else if logClient != nil {
		// No dbus: section, but if the policy mounts a bus socket directly,
		// intercept it with a log-only proxy so D-Bus traffic is still visible
		// in journalctl. The proxy runs in passthrough mode (no --filter).
		sessionBusPath := filepath.Join(runtimeDir, "bus")
		systemBusPath := "/var/run/dbus/system_bus_socket"
		hasSession := removeBusSocket(&cfg.Filesystem.RW, sessionBusPath) ||
			removeBusSocket(&cfg.Filesystem.RO, sessionBusPath)
		hasSystem := removeBusSocket(&cfg.Filesystem.RW, systemBusPath) ||
			removeBusSocket(&cfg.Filesystem.RO, systemBusPath)
		if hasSession || hasSystem {
			logFn := func(bus, verdict, msg string) {
				logClient.DBusLog(toolName, bus, verdict, msg)
			}
			dbusProxy, dbusErr := pshieldbus.StartLogOnly(runtimeDir, hasSession, hasSystem, logFn)
			if dbusErr == nil {
				ownPIDs = append(ownPIDs, dbusProxy.PIDs()...)
			}
			if dbusErr != nil {
				fmt.Fprintf(os.Stderr, "[pshield] warning: D-Bus log-only proxy failed: %v\n", dbusErr)
			} else {
				defer dbusProxy.Stop()
				opts.DBusSessionSocket = dbusProxy.FilteredSessionSocket
				opts.DBusSystemSocket = dbusProxy.FilteredSystemSocket
				if !quiet {
					banner.Info("D-Bus log-only proxy active (no dbus: section; logging all traffic)")
				}
			}
		}
	}

	if err := sandbox.CheckMountDeny(cfg, opts, defaults.Pwd.Deny); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}
	if err := sandbox.CheckMountRuntimeDir(cfg, opts, filepath.Join(runtimeDir, "pshield")); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}

	// What content mounts and environment.overwrite values render with.
	templateParams := policy.ContentParams{
		Proxy:        !bridgeSkipped,
		BridgeBinary: opts.BridgeBinary,
		ProxyPort:    opts.ProxyPort,
		Now:          time.Now(),
	}

	// A prepend/append content mount copies a host file into the sandbox,
	// so its source gets the same deny and runtime-dir checks as a mount.
	if len(contentEntries) > 0 {
		sources := sandbox.ContentSourceConfig(contentEntries)
		if err := sandbox.CheckMountDeny(sources, sandbox.Options{}, defaults.Pwd.Deny); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: content mount source: %v\n", err)
			return 1
		}
		if err := sandbox.CheckMountRuntimeDir(sources, sandbox.Options{}, filepath.Join(runtimeDir, "pshield")); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: content mount source: %v\n", err)
			return 1
		}
		files, notes, err := sandbox.RenderContentMounts(contentEntries, filesDir, templateParams,
			func(p string) bool { return sandbox.PathMounted(cfg, opts, p) },
			func(p string) (string, bool) { return sandbox.WritableRoot(cfg, opts, p) })
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
			return 1
		}
		if !quiet {
			for _, n := range notes {
				banner.Warning(n)
			}
		}
		opts.ContentFiles = files
	}

	// SOCKS5 UDP needs pshield-service's udp.sock; an older service without
	// it just means the bridge refuses UDP ASSOCIATE.
	if _, err := os.Stat(opts.UDPSockHost); bridgeSkipped || err != nil {
		opts.UDPSockHost = ""
	}

	// Granted actions: the socket, served from here, and the mounts that let
	// the sandbox reach it. In the run's files dir, so the service's reaper
	// removes it if this process is SIGKILLed.
	if len(actionNames) > 0 {
		actionsDir := filepath.Join(filesDir, "actions")
		if err := os.MkdirAll(actionsDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: create actions dir: %v\n", err)
			return 1
		}
		granted := make(map[string]*workspace.Action, len(actionNames))
		for _, name := range actionNames {
			granted[name] = layers[0].Actions[name]
		}
		broker, berr := startActionBroker(filepath.Join(actionsDir, actionSocketName), &actionBroker{
			root: wsRoot, tool: toolName, runID: sandbox.LogRunID(token), actions: granted, log: logClient,
			approved: approvedAction(d.ConfigDir, wsRoot, layers[0]),
		})
		if berr != nil {
			fmt.Fprintf(os.Stderr, "pshield: listen for actions: %v\n", berr)
			return 1
		}
		defer broker.Close()
		opts.ActionsDirOnHost = actionsDir
		opts.ActionsDirInSandbox = actionDirInSandbox

		// A script's forward line runs pshield inside the sandbox.
		pshieldPath := filepath.Join(d.BinDir, "pshield")
		if !sandbox.PathMounted(cfg, opts, pshieldPath) {
			opts.ContentFiles = append(opts.ContentFiles, sandbox.ContentFile{Host: pshieldPath, Sandbox: pshieldPath})
		}
	}

	execName, execPrefix := entrypointSpec(cfg, toolName)
	hostPath, lookErr := exec.LookPath(execName)
	if lookErr != nil {
		fmt.Fprintf(os.Stderr, "pshield: %q not found in PATH — is it installed?\n", execName)
		return 1
	}
	realBinary := hostPath
	if resolved, err := filepath.EvalSymlinks(hostPath); err == nil {
		realBinary = resolved
	}
	opts.ToolPath = hostPath

	for _, w := range cfg.ShellVarWarnings() {
		fmt.Fprintf(os.Stderr, "pshield: warning: %s\n", w)
	}
	now := time.Now()
	forcedArgs, err := cfg.EvaluateForcedArgs(toolArgs, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: evaluate forced args: %v\n", err)
		return 1
	}
	if len(forcedArgs) > 0 {
		if !quiet {
			banner.ForcedArgs(toolName, toolArgs, forcedArgs, append(toolArgs, forcedArgs...))
		}
		toolArgs = append(toolArgs, forcedArgs...)
	}

	// Prepend the entrypoint's fixed arguments (e.g. `-c SCRIPT nvm`) ahead of
	// the user's args so the interpreter forwards them as positional parameters.
	if len(execPrefix) > 0 {
		combined := make([]string, 0, len(execPrefix)+len(toolArgs))
		combined = append(combined, execPrefix...)
		combined = append(combined, toolArgs...)
		toolArgs = combined
	}

	envOverwrites, skippedEnv, err := cfg.EvaluateEnvOverwrites(templateParams)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: evaluate env overwrites: %v\n", err)
		return 1
	}
	if !quiet {
		for _, name := range skippedEnv {
			banner.Warning(fmt.Sprintf("%s not set: its value uses the pshield proxy, which this run does not have", name))
		}
	}
	opts.EnvOverwrites = envOverwrites
	opts.Debug = defaults.Debug

	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		fmt.Fprintln(os.Stderr, "pshield: bwrap not found in PATH; install bubblewrap")
		return 1
	}

	var traceLogPath string
	var tracePipeR *os.File
	var tracePipeW *os.File
	var traceWg sync.WaitGroup

	if defaults.Debug {
		traceLib := filepath.Join(d.ShareDir, "libpshield-trace.so")
		if _, statErr := os.Stat(traceLib); os.IsNotExist(statErr) {
			fmt.Fprintf(os.Stderr, "[pshield debug] %s not found, so libc calls are not traced; reinstall pshield (the .deb and the tarball both ship it)\n", traceLib)
		} else if statErr != nil {
			fmt.Fprintf(os.Stderr, "[pshield debug] libc calls are not traced: %v\n", statErr)
		} else if r, w, perr := os.Pipe(); perr != nil {
			fmt.Fprintf(os.Stderr, "[pshield debug] libc calls are not traced: trace pipe: %v\n", perr)
		} else if f, ferr := os.CreateTemp("", "pshield-trace-*.log"); ferr != nil {
			r.Close()
			w.Close()
			fmt.Fprintf(os.Stderr, "[pshield debug] libc calls are not traced: trace log: %v\n", ferr)
		} else {
			traceLogPath = f.Name()
			f.Close()
			// Also on the early returns below, before the trace goroutine
			// starts. Closing a pipe end twice is harmless.
			defer os.Remove(traceLogPath) //nolint:errcheck
			defer r.Close()
			defer w.Close()
			opts.TraceLibrary = traceLib
			tracePipeR, tracePipeW = r, w
		}
	}

	// ExtraFiles[i] is fd 3+i in bwrap, the bridge, and the tool. The trace
	// library writes to fd 3, so the trace pipe goes first.
	var extraFiles []*os.File
	if tracePipeW != nil {
		extraFiles = append(extraFiles, tracePipeW)
	}
	// The bridge reads the token from an inherited pipe (and closes it), so
	// it is on no command line. The pipe holds it until then: write, close
	// the write end, pass the read end.
	if !bridgeSkipped {
		tokenR, tokenW, perr := os.Pipe()
		if perr != nil {
			fmt.Fprintf(os.Stderr, "pshield: token pipe: %v\n", perr)
			return 1
		}
		defer tokenR.Close()
		_, werr := tokenW.WriteString(token)
		tokenW.Close()
		if werr != nil {
			fmt.Fprintf(os.Stderr, "pshield: token pipe: %v\n", werr)
			return 1
		}
		opts.TokenFD = 3 + len(extraFiles)
		extraFiles = append(extraFiles, tokenR)
	}

	// Project mounts are opened here without following symlinks and bound
	// from the descriptors, so the path a sandbox could have changed is
	// never resolved again. bwrap before 0.7 has no --bind-fd: there the
	// checked path is bound, which leaves a race with a concurrent sandbox.
	projectFiles, setProjectFD, err := sandbox.OpenProjectMounts(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		return 1
	}
	for _, f := range projectFiles {
		defer f.Close()
	}
	if len(projectFiles) > 0 && sandbox.BwrapBindsFD(bwrapPath) {
		for i, f := range projectFiles {
			setProjectFD[i](3 + len(extraFiles))
			extraFiles = append(extraFiles, f)
		}
	}

	bwrapArgs, err := sandbox.BuildBwrapArgs(cfg, opts, realBinary, toolArgs)
	var stale *sandbox.StaleWorkspaceError
	if errors.As(err, &stale) {
		fmt.Fprintf(os.Stderr, "pshield: %v\n", err)
		fmt.Fprintf(os.Stderr, "  unregister it: sudo pshield workspace remove %s\n", stale.Root)
		fmt.Fprintln(os.Stderr, "  or every missing one: sudo pshield workspace prune")
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: build sandbox args: %v\n", err)
		return 1
	}

	if defaults.Debug {
		fmt.Fprintf(os.Stderr, "[pshield debug] tool:    %s\n", toolName)
		fmt.Fprintf(os.Stderr, "[pshield debug] profile: %s\n", profilePath)
		if hostPath != realBinary {
			fmt.Fprintf(os.Stderr, "[pshield debug] binary:  %s (found on the host PATH as %s)\n", realBinary, hostPath)
		} else {
			fmt.Fprintf(os.Stderr, "[pshield debug] binary:  %s (found on the host PATH)\n", realBinary)
		}
		fmt.Fprintf(os.Stderr, "[pshield debug] command: bwrap %v\n", bwrapArgs)
		fmt.Fprintf(os.Stderr, "[pshield debug] network logs: journalctl --user -u pshield-service -n 50\n")
	}

	if tracePipeR != nil {
		traceWg.Add(1)
		go func() {
			defer traceWg.Done()
			defer tracePipeR.Close()

			tmpFile, ferr := os.OpenFile(traceLogPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if ferr != nil {
				return
			}
			defer tmpFile.Close()

			scanner := bufio.NewScanner(tracePipeR)
			scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
			for scanner.Scan() {
				line := scanner.Text()
				fmt.Fprintln(tmpFile, line)
				if logClient != nil {
					logClient.DebugTrace(toolName, line)
				}
			}
		}()
	}

	cmd := exec.Command(bwrapPath, bwrapArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = extraFiles

	// The service kills every process under the lease's entries if this
	// process dies without cleaning up. A process that has already exited
	// (no readable identity) is left out.
	recordRun := func(r runPIDs) {
		id := func(pid int) sandbox.ProcID {
			p, _ := sandbox.ReadProcID(pid)
			return p
		}
		lease.Bwrap, lease.Sandbox, lease.Adopted = id(r.Bwrap), id(r.Init), nil
		for _, a := range r.Adopted {
			if p := id(a); p.PID > 0 {
				lease.Adopted = append(lease.Adopted, p)
			}
		}
		if err := sandbox.WriteLease(tokenDir, token, lease); err != nil {
			fmt.Fprintf(os.Stderr, "pshield: warning: record sandbox in lease: %v\n", err)
		}
	}
	code, runErr := supervise(cmd, policy.StopTimeout(cfg.StopTimeout, defaults.StopTimeout), toolName, ownPIDs, recordRun)

	if tracePipeW != nil {
		tracePipeW.Close()
	}
	traceWg.Wait()

	if traceLogPath != "" {
		rwPaths, _ := sandbox.ExpandedRWPaths(cfg)
		roPaths, _ := sandbox.ExpandedROPaths(cfg)
		roAppendPaths, _ := sandbox.ExpandedROAppendPaths(opts)
		reportDebugFindings(os.Stderr, traceLogPath, rwPaths, roPaths, bwrapArgs, roAppendPaths)
	}

	if runErr != nil {
		fmt.Fprintf(os.Stderr, "pshield: exec bwrap: %v\n", runErr)
		return 1
	}
	fmt.Fprint(os.Stderr, userNSHint(code, userNSRestricted, minimalBwrapWorks(bwrapPath)))
	if logClient != nil {
		logClient.Stop(toolName, code)
	}
	return code
}

// removeBusSocket removes entries from a filesystem mount list that resolve to
// the given bus socket path after environment variable expansion. Returns true
// if an entry was removed.
func removeBusSocket(entries *[]policy.Mount, busPath string) bool {
	var filtered []policy.Mount
	found := false
	for _, m := range *entries {
		// Match on the sandbox-side (destination) path — that is where the bus
		// socket appears inside the sandbox.
		expanded := os.ExpandEnv(m.Sandbox)
		if strings.HasPrefix(expanded, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				expanded = filepath.Join(home, expanded[2:])
			}
		}
		if expanded == busPath {
			found = true
			continue
		}
		filtered = append(filtered, m)
	}
	if found {
		*entries = filtered
	}
	return found
}

func isAllowedFSPath(p string, allowed, system []string) bool {
	for _, s := range system {
		if p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	for _, a := range allowed {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

// reportDebugFindings parses a trace log (from libpshield-trace.so) and reports:
//   - filesystem writes outside rw mounts
//   - filesystem reads outside ro+rw mounts where the path exists on the host
//     (indicating a missing ro entry in the policy)
//   - environment variable reads (getenv calls intercepted by the trace library)
func reportDebugFindings(w io.Writer, logPath string, rwPaths, roPaths []string, bwrapArgs []string, roAppendPaths []string) {
	ephemeral := []string{"/tmp", "/run", "/proc", "/dev"}
	systemRO := roAppendPaths

	f, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer f.Close()

	// Every trace line starts with "PID fn(". Anchoring on that prefix keeps
	// an exec/spawn line whose argv happens to contain `open("...` from being
	// misread as a file access. The optional 64 suffix covers glibc's
	// large-file variants (open64, openat64, creat64).
	openAnyRe := regexp.MustCompile(`^\d+ (?:SYS_)?open(?:at)?(?:64)?\([^"]*"([^"]+)"`)
	writeFlagsRe := regexp.MustCompile(`\b(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)\b`)
	mkdirRe := regexp.MustCompile(`^\d+ (?:SYS_)?mkdirat?\((?:[^,]*,\s*)?"([^"]+)"`)
	creatRe := regexp.MustCompile(`^\d+ (?:SYS_)?creat(?:64)?\("([^"]+)"`)
	getenvRe := regexp.MustCompile(`^\d+ getenv\("([^"]+)"\)\s*=\s*(\S+)`)

	seenWrite := make(map[string]bool)
	seenRead := make(map[string]bool)
	seenGetenv := make(map[string]bool)
	var writeOutliers, readOutliers, envFound, envMissing []string

	allAllowed := append(append([]string(nil), rwPaths...), roPaths...)
	allSystem := append(ephemeral, systemRO...)

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()

		if m := getenvRe.FindStringSubmatch(line); m != nil {
			varName := m[1]
			if seenGetenv[varName] {
				continue
			}
			seenGetenv[varName] = true
			if m[2] == "nil" || m[2] == "0x0" || m[2] == "(null)" {
				envMissing = append(envMissing, varName)
			} else {
				envFound = append(envFound, varName)
			}
			continue
		}

		failed := strings.Contains(line, " = -1 ")
		enoent := strings.Contains(line, "ENOENT")

		var p string
		isWrite := false

		switch {
		case openAnyRe.MatchString(line):
			p = openAnyRe.FindStringSubmatch(line)[1]
			isWrite = writeFlagsRe.MatchString(line)
		case mkdirRe.MatchString(line):
			p = mkdirRe.FindStringSubmatch(line)[1]
			isWrite = true
		case creatRe.MatchString(line):
			p = creatRe.FindStringSubmatch(line)[1]
			isWrite = true
		}

		if p == "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "/newroot") {
			continue
		}

		if isWrite {
			if failed || seenWrite[p] || isAllowedFSPath(p, rwPaths, ephemeral) {
				continue
			}
			seenWrite[p] = true
			writeOutliers = append(writeOutliers, p)
		} else {
			if !enoent || seenRead[p] {
				continue
			}
			if _, statErr := os.Stat(p); statErr != nil {
				continue
			}
			if isAllowedFSPath(p, allAllowed, allSystem) {
				continue
			}
			seenRead[p] = true
			readOutliers = append(readOutliers, p)
		}
	}

	if len(writeOutliers) > 0 {
		fmt.Fprintln(w, "[pshield debug] filesystem writes outside rw paths:")
		for _, p := range writeOutliers {
			fmt.Fprintf(w, "  %s\n", p)
		}
	}
	if len(readOutliers) > 0 {
		fmt.Fprintln(w, "[pshield debug] filesystem reads outside ro/rw paths (consider adding to ro):")
		for _, p := range readOutliers {
			fmt.Fprintf(w, "  %s\n", p)
		}
	}

	if len(envFound) > 0 || len(envMissing) > 0 {
		fmt.Fprintln(w, "[pshield debug] environment variable reads by tool:")
		for _, v := range envFound {
			fmt.Fprintf(w, "  %s\n", v)
		}
		for _, v := range envMissing {
			fmt.Fprintf(w, "  %s (not set — add to policy if needed)\n", v)
		}
	}
}
