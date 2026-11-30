// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/zentic-software/pshield/internal/policy"
)

// BwrapSandbox implements Sandbox using bubblewrap (bwrap) on Linux.
type BwrapSandbox struct{}

// New returns the platform sandbox implementation.
func New() Sandbox {
	return &BwrapSandbox{}
}

// Build returns an exec.Cmd that launches the tool inside a bwrap sandbox.
func (b *BwrapSandbox) Build(cfg *policy.Config, opts Options, tool Command) (*exec.Cmd, error) {
	args, err := BuildBwrapArgs(cfg, opts, tool.Path, tool.Args)
	if err != nil {
		return nil, err
	}
	bwrapPath, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("bwrap not found in PATH; install bubblewrap")
	}
	return exec.Command(bwrapPath, args...), nil
}

// BuildBwrapArgs returns the complete argument list for bwrap (not including
// "bwrap" itself), ending with -- <bridge> <bridge-flags> -- <binary> <tool-args>.
// <binary> is opts.ToolPath when it reaches realBinary inside the sandbox (see
// toolPathLinks), else realBinary.
func BuildBwrapArgs(cfg *policy.Config, opts Options, realBinary string, toolArgs []string) ([]string, error) {
	var args []string

	// Namespace isolation — share: entries opt out of specific unshares.
	// share: [net] is rejected for tool YAML profiles by policy validation;
	// it can only be introduced by a registered workspace (which is the
	// trust anchor for that decision). When net is shared the bridge,
	// proxy-socket bind, and HTTP_PROXY env injection are all skipped by
	// default (see conditionals below). Setting
	// network.keep_proxy_env_on_share_net=true reverses that and keeps the
	// bridge active for tools that voluntarily honor HTTP_PROXY.
	shared := make(map[string]bool, len(cfg.Share))
	for _, ns := range cfg.Share {
		shared[ns] = true
	}
	skipBridge := shared["net"] && !cfg.Network.KeepProxyEnvOnShareNet
	if !shared["net"] {
		args = append(args, "--unshare-net")
	}
	if !shared["pid"] {
		args = append(args, "--unshare-pid")
	}
	if !shared["uts"] {
		args = append(args, "--unshare-uts")
	}
	if !shared["ipc"] {
		args = append(args, "--unshare-ipc")
	}

	// Ephemeral scratch areas
	args = append(args, "--tmpfs", "/tmp", "--tmpfs", "/run", "--proc", "/proc", "--dev", "/dev")

	// Per-policy read-write mounts. Each mount may remap a host source to a
	// different sandbox destination; bwrap auto-creates the destination mount
	// point, so a remap is just a --bind with distinct src/dst. Every policy
	// and append source is bound by its resolved path (mountSource).
	for _, m := range cfg.Filesystem.RW {
		if m.FD != 0 {
			// A project path, opened without following symlinks
			// (OpenProjectMounts): bind what was opened.
			args = append(args, "--bind-fd", strconv.Itoa(m.FD), m.Sandbox)
			pins, err := protectMount("--bind", m.Host, m.Sandbox, opts.Protected)
			if err != nil {
				return nil, err
			}
			args = append(args, pins...)
			continue
		}
		pairs, err := expandMountPairs(m)
		if err != nil {
			return nil, fmt.Errorf("expand rw path %q: %w", m.Host, err)
		}
		for _, pr := range pairs {
			src, dst := mountSource(pr[0]), pr[1]
			info, statErr := os.Stat(src)
			switch {
			case m.File:
				if err := ensureFile(src, m.Initial, info, statErr); err != nil {
					return nil, err
				}
			case statErr == nil && !info.IsDir():
				// Existing file — bind-mount directly; MkdirAll would fail.
			default:
				if err := os.MkdirAll(src, 0o755); err != nil {
					return nil, fmt.Errorf("mkdir %q: %w", src, err)
				}
			}
			args = append(args, "--bind", src, dst)
			pins, err := protectMount("--bind", src, dst, opts.Protected)
			if err != nil {
				return nil, err
			}
			args = append(args, pins...)
		}
	}

	// Per-policy read-only mounts. Content entries are bound from
	// opts.ContentFiles below (the launcher renders and removes them first).
	for _, m := range cfg.Filesystem.RO {
		if m.IsContent {
			continue
		}
		if m.FD != 0 {
			args = append(args, "--ro-bind-fd", strconv.Itoa(m.FD), m.Sandbox)
			continue
		}
		pairs, err := expandMountPairs(m)
		if err != nil {
			return nil, fmt.Errorf("expand ro path %q: %w", m.Host, err)
		}
		for _, pr := range pairs {
			args = appendROBindIfExists(args, mountSource(pr[0]), pr[1])
		}
	}

	// Per-policy device bind mounts (e.g. /dev/dri, /dev/shm).
	// Uses --dev-bind to preserve device major/minor numbers.
	for _, m := range cfg.Filesystem.DevBind {
		pairs, err := expandMountPairs(m)
		if err != nil {
			return nil, fmt.Errorf("expand dev_bind path %q: %w", m.Host, err)
		}
		for _, pr := range pairs {
			src := mountSource(pr[0])
			if _, statErr := os.Stat(src); statErr == nil {
				args = append(args, "--dev-bind", src, pr[1])
				pins, err := protectMount("--dev-bind", src, pr[1], opts.Protected)
				if err != nil {
					return nil, err
				}
				args = append(args, pins...)
			}
		}
	}

	// Site-wide read-write mounts appended from config.yaml.
	for _, rawPath := range opts.RWAppend {
		paths, err := expandAppendPath(rawPath)
		if err != nil {
			return nil, fmt.Errorf("expand defaults rw_append path %q: %w", rawPath, err)
		}
		for _, p := range paths {
			src := mountSource(p)
			info, statErr := os.Stat(src)
			if statErr == nil && !info.IsDir() {
				args = append(args, "--bind", src, p)
			} else {
				if err := os.MkdirAll(src, 0o755); err != nil {
					return nil, fmt.Errorf("mkdir %q: %w", src, err)
				}
				args = append(args, "--bind", src, p)
			}
			pins, err := protectMount("--bind", src, p, opts.Protected)
			if err != nil {
				return nil, err
			}
			args = append(args, pins...)
		}
	}

	// Site-wide read-only mounts appended from config.yaml.
	// Collect the expanded paths so the binary-mount check below can skip
	// paths that are already covered by these mounts.
	var roAppendMounted []string
	for _, rawPath := range opts.ROAppend {
		paths, err := expandAppendPath(rawPath)
		if err != nil {
			return nil, fmt.Errorf("expand defaults ro_append path %q: %w", rawPath, err)
		}
		for _, p := range paths {
			args = appendROBindIfExists(args, mountSource(p), p)
			roAppendMounted = append(roAppendMounted, p)
		}
	}

	// Synthetic /etc/passwd and /etc/group (single invoking user). The sandbox
	// runs with the host uid but default-deny omits these files, so
	// getpwuid(uid) fails and breaks tools like ssh-keygen, git, and gpg.
	// Skipped when the tool already provides a real /etc/passwd (or mounts a
	// parent such as /etc), so an explicit bind always wins. bwrap auto-creates
	// the /etc parent for the bind destination.
	if opts.PasswdFile != "" && !pathAlreadyMounted(cfg, opts, "/etc/passwd") {
		args = appendROBindIfExists(args, opts.PasswdFile, "/etc/passwd")
	}
	if opts.GroupFile != "" && !pathAlreadyMounted(cfg, opts, "/etc/group") {
		args = appendROBindIfExists(args, opts.GroupFile, "/etc/group")
	}

	// Rendered content mounts (filesystem.ro entries with content:) come
	// after every other file mount, so they overlay a file inside any
	// ro-bound directory above (e.g. /etc/ssh/ssh_config under ro: [/etc]).
	for _, f := range opts.ContentFiles {
		args = append(args, "--ro-bind", f.Host, f.Sandbox)
	}

	// Bind the proxy socket into the sandbox (crosses network namespace via filesystem).
	// Skipped only when the bridge is also skipped (i.e. share:[net] without
	// keep_proxy_env_on_share_net). With the bridge active we still need
	// the unix socket inside the sandbox even though the netns is shared.
	// Read-only: every run shares these two inodes, and through a writable
	// bind a tool could chmod them and cut off every other run. connect()
	// needs write permission on the socket inode, which a read-only mount
	// does not take away.
	if !skipBridge {
		if opts.TokenFD < 3 {
			return nil, fmt.Errorf("no token descriptor for pshield-bridge")
		}
		args = append(args, "--ro-bind", opts.ProxySockHost, opts.ProxySockSandbox)
		if opts.UDPSockHost != "" {
			args = append(args, "--ro-bind", opts.UDPSockHost, opts.UDPSockSandbox)
		}
	}

	// Bind filtered D-Bus sockets into the sandbox (from xdg-dbus-proxy).
	// Note: the --setenv calls for DBUS_SESSION_BUS_ADDRESS and GIO_USE_PORTALS
	// are placed AFTER --clearenv below — bwrap processes args in order, so
	// --setenv before --clearenv would be wiped.
	if opts.DBusSessionSocket != "" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		busPath := filepath.Join(runtimeDir, "bus")
		args = append(args, "--bind", opts.DBusSessionSocket, busPath)
	}
	if opts.DBusSystemSocket != "" {
		args = append(args, "--bind", opts.DBusSystemSocket, "/var/run/dbus/system_bus_socket")
	}

	// Bind the forward_sandbox_to_host directory into the sandbox so
	// pshield-bridge can listen on its unix socket for inbound connections
	// originated by pshield-service (host's 127.0.0.1:<port> → sandbox).
	if opts.SandboxToHostDirOnHost != "" {
		args = append(args, "--bind", opts.SandboxToHostDirOnHost, opts.SandboxToHostDirInSandbox)
	}

	// Bind the forward_host_to_sandbox directory into the sandbox so
	// pshield-bridge can dial pshield-service when the sandboxed tool
	// connects to its own 127.0.0.1:<port> (sandbox → host's 127.0.0.1:<port>).
	if opts.HostToSandboxDirOnHost != "" {
		args = append(args, "--bind", opts.HostToSandboxDirOnHost, opts.HostToSandboxDirInSandbox)
	}

	// The socket of this run's granted actions, served by the pshield
	// launcher outside the sandbox. Only a run with a grant has it.
	if opts.ActionsDirOnHost != "" {
		args = append(args, "--ro-bind", opts.ActionsDirOnHost, opts.ActionsDirInSandbox)
	}

	// Environment: clear all variables, then pass only what the policy permits.
	args = append(args, "--clearenv")
	for _, entry := range os.Environ() {
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			continue
		}
		if cfg.IsEnvAllowed(parts[0]) {
			args = append(args, "--setenv", parts[0], parts[1])
		}
	}
	// Environment overwrites: set to policy-defined values, overriding any
	// host value. Sorted for deterministic bwrap arg order.
	if len(opts.EnvOverwrites) > 0 {
		owKeys := make([]string, 0, len(opts.EnvOverwrites))
		for k := range opts.EnvOverwrites {
			owKeys = append(owKeys, k)
		}
		sort.Strings(owKeys)
		for _, k := range owKeys {
			args = append(args, "--setenv", k, opts.EnvOverwrites[k])
		}
	}
	// HTTP_PROXY/HTTPS_PROXY/ALL_PROXY point the tool at pshield-bridge.
	// Skipped only when the bridge is also skipped — share:[net] +
	// keep_proxy_env_on_share_net keeps these set even though the netns
	// is shared, preserving enforcement for tools that honor proxy env vars.
	//
	// ALL_PROXY is the SOCKS5 face of the same bridge port, for clients that
	// read nothing else. Clients that read both prefer the protocol-specific
	// variable, so HTTP(S) traffic keeps using HTTP CONNECT. socks5h (not
	// socks5) makes the client send the hostname: the sandbox has no DNS, and
	// policy matches hostnames. Each variable is also set in lowercase,
	// because curl ignores uppercase HTTP_PROXY and wget reads only lowercase.
	if !skipBridge {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%s", opts.ProxyPort)
		socksURL := fmt.Sprintf("socks5h://127.0.0.1:%s", opts.ProxyPort)
		for _, kv := range [][2]string{
			{"HTTP_PROXY", proxyURL},
			{"HTTPS_PROXY", proxyURL},
			{"ALL_PROXY", socksURL},
			{"NO_PROXY", "127.0.0.1,localhost"},
		} {
			args = append(args,
				"--setenv", kv[0], kv[1],
				"--setenv", strings.ToLower(kv[0]), kv[1],
			)
		}
	}

	// D-Bus environment overrides — placed after --clearenv so they persist.
	if opts.DBusSessionSocket != "" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		busPath := filepath.Join(runtimeDir, "bus")
		// Override DBUS_SESSION_BUS_ADDRESS to point at our filtered socket.
		// The host may use an abstract socket (unix:abstract=...) which lives
		// in the network namespace — inaccessible after --unshare-net. By
		// forcing a path-based address, the sandbox always routes through our
		// xdg-dbus-proxy.
		args = append(args, "--setenv", "DBUS_SESSION_BUS_ADDRESS", "unix:path="+busPath)
		// Tell GLib/GIO to use XDG portals (e.g. org.freedesktop.portal.OpenURI)
		// instead of trying to launch applications directly. Without this,
		// xdg-open → gio open tries to find browser binaries that aren't in
		// the sandbox. With this, it routes through the D-Bus portal which
		// tells the host to open the URL.
		args = append(args, "--setenv", "GIO_USE_PORTALS", "1")
	}

	// Bind-mount the tool binary if it is not already covered by one of the
	// site-wide ro_append mounts (e.g. /usr from config.yaml). This handles
	// binaries installed in user-local paths like ~/.local/bin which are not
	// accessible inside the sandbox by default.
	if filepath.IsAbs(realBinary) && !isUnderSystemMount(realBinary, roAppendMounted) {
		for _, dir := range parentDirs(realBinary) {
			args = append(args, "--dir", dir)
		}
		args = appendROBindIfExists(args, realBinary, realBinary)
	}

	// Debug tracing via LD_PRELOAD. The trace library is ro-bind-mounted into
	// the sandbox and LD_PRELOAD is set so every process (including children
	// forked by the tool) writes trace lines to fd 3.
	if opts.TraceLibrary != "" {
		if _, statErr := os.Stat(opts.TraceLibrary); statErr == nil {
			for _, dir := range parentDirs(opts.TraceLibrary) {
				args = append(args, "--dir", dir)
			}
			args = append(args, "--ro-bind", opts.TraceLibrary, opts.TraceLibrary)
			args = append(args, "--setenv", "LD_PRELOAD", opts.TraceLibrary)
		}
	}

	// Run the tool through the path it was found at, so its argv[0] is the
	// name it was called by. After every mount, which toolPathLinks reads.
	command := realBinary
	if links, ok := toolPathLinks(args, opts.ToolPath, realBinary); ok {
		for _, l := range links {
			for _, dir := range parentDirs(l[1]) {
				args = append(args, "--dir", dir)
			}
			args = append(args, "--symlink", l[0], l[1])
		}
		command = opts.ToolPath
	}

	// Propagate debug mode into the sandbox via the same PSHIELD_DEBUG toggle
	// used on the host, so pshield-bridge (which runs under --clearenv and can't
	// otherwise see it) emits its per-connection port-forward diagnostics. Off
	// by default those are suppressed: a forward_sandbox_to_host port with
	// nothing listening in the sandbox (e.g. a different tool is running) is
	// expected and must not spam the tool's terminal.
	if opts.Debug {
		args = append(args, "--setenv", "PSHIELD_DEBUG", "1")
	}

	// Last, so nothing above (the host's value, an overwrite) can change it.
	args = append(args, "--setenv", policy.SandboxEnvVar, "1")

	// Separator before the command
	args = append(args, "--")

	// pshield-bridge invocation. When net is shared without
	// keep_proxy_env_on_share_net the bridge is skipped entirely — the tool
	// runs as a direct child of bwrap and uses the host network stack
	// without any pshield mediation. Whenever share:[net] is set (with or
	// without keep_proxy_env_on_share_net), the launcher drops the port
	// forwarding lists with a warning: the tool's loopback is then the host's.
	if !skipBridge {
		if opts.TokenFD < 3 {
			return nil, fmt.Errorf("no token descriptor for pshield-bridge")
		}
		args = append(args,
			opts.BridgeBinary,
			"--socket", opts.ProxySockSandbox,
			"--port", opts.ProxyPort,
			"--tool", opts.ToolName,
			"--token-fd", fmt.Sprint(opts.TokenFD),
		)
		if opts.UDPSockHost != "" {
			args = append(args, "--udp-socket", opts.UDPSockSandbox)
		}
		if opts.SandboxToHostDirInSandbox != "" {
			args = append(args, "--sandbox-to-host-dir", opts.SandboxToHostDirInSandbox)
		}
		if opts.HostToSandboxDirInSandbox != "" && len(opts.HostToSandboxPorts) > 0 {
			args = append(args, "--host-to-sandbox-dir", opts.HostToSandboxDirInSandbox)
			for _, p := range opts.HostToSandboxPorts {
				args = append(args, "--host-to-sandbox-port", fmt.Sprintf("%d", p))
			}
		}
		args = append(args, "--")
	}

	args = append(args, command)
	args = append(args, toolArgs...)

	return args, nil
}

// mountSource returns the host path bwrap is given for a policy or append
// mount source: absolute and symlink-resolved (through the deepest existing
// ancestor for a path not created yet), the form CheckMountDeny,
// CheckMountRuntimeDir, and protectMount check. bwrap would otherwise follow
// the links itself when it mounts, and a link changed after the checks would
// mount a path nothing checked.
// ensureFile makes the source of a file: rw mount a file. A missing one is
// created with the mount's initial content (a tool may reject an empty file,
// as Claude does an empty JSON config), readable and writable by the user
// only. O_EXCL|O_NOFOLLOW refuse a path that appeared meanwhile or is a
// dangling symlink, so the creation cannot be steered elsewhere. A directory
// there is refused: it is what an rw mount of the missing file made before
// file: existed.
func ensureFile(src, initial string, info os.FileInfo, statErr error) error {
	if statErr == nil {
		if info.IsDir() {
			return fmt.Errorf("%q is a directory, but the profile mounts a file there (file: true): remove it", src)
		}
		return nil
	}
	if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat %q: %w", src, statErr)
	}
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		return fmt.Errorf("mkdir %q: %w", filepath.Dir(src), err)
	}
	f, err := os.OpenFile(src, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create %q: %w", src, err)
	}
	if _, err := f.WriteString(initial); err != nil {
		f.Close()
		return fmt.Errorf("write %q: %w", src, err)
	}
	return f.Close()
}

func mountSource(src string) string {
	if abs, err := filepath.Abs(src); err == nil {
		src = abs
	}
	return ResolveSymlinks(src)
}

func appendROBindIfExists(args []string, src, dst string) []string {
	if _, err := os.Stat(src); err == nil {
		return append(args, "--ro-bind", src, dst)
	}
	return args
}

// isUnderSystemMount reports whether p is already covered by one of the
// site-wide ro_append mounts that have been bind-mounted into the sandbox.
// mountedROPaths contains the expanded paths actually passed to bwrap.
func isUnderSystemMount(p string, mountedROPaths []string) bool {
	for _, mount := range mountedROPaths {
		if p == mount || strings.HasPrefix(p, mount+"/") {
			return true
		}
	}
	return false
}

// PathMounted reports whether target lies at or under a mount destination of
// cfg's filesystem lists or the site-wide append lists.
func PathMounted(cfg *policy.Config, opts Options, target string) bool {
	return pathAlreadyMounted(cfg, opts, target)
}

// pathAlreadyMounted reports whether target (e.g. "/etc/passwd") is already
// provided by one of the tool's per-policy mounts or the site-wide append
// mounts — either an exact mount of target or a mount of an ancestor directory
// that contains it. Used to suppress the synthetic /etc/passwd and /etc/group
// binds when the tool intentionally supplies a real one, so the explicit mount
// always wins. Expansion failures are treated as "not mounted" (the entry is
// skipped at render time too).
func pathAlreadyMounted(cfg *policy.Config, opts Options, target string) bool {
	// Per-tool mounts: compare against the sandbox-side (destination) path,
	// since the question is whether the tool already provides `target` inside
	// the sandbox.
	for _, list := range [][]policy.Mount{cfg.Filesystem.RW, cfg.Filesystem.RO, cfg.Filesystem.DevBind} {
		for _, m := range list {
			pairs, err := expandMountPairs(m)
			if err != nil {
				continue
			}
			for _, pr := range pairs {
				dst := pr[1]
				if dst == target || strings.HasPrefix(target, dst+"/") {
					return true
				}
			}
		}
	}
	// Site-wide append lists are same-path (host == sandbox).
	for _, list := range [][]string{opts.RWAppend, opts.ROAppend} {
		for _, raw := range list {
			paths, err := expandAppendPath(raw)
			if err != nil {
				continue
			}
			for _, p := range paths {
				if p == target || strings.HasPrefix(target, p+"/") {
					return true
				}
			}
		}
	}
	return false
}

// parentDirs returns the ordered list of ancestor directories of p that need
// to exist in the sandbox before p can be bind-mounted. bwrap's --dir requires
// the parent to exist, so we emit every level from the root down.
// p must be an absolute path; the path itself is excluded (only its parents).
func parentDirs(p string) []string {
	dir := filepath.Dir(p)
	var dirs []string
	for dir != "/" && dir != "." {
		dirs = append([]string{dir}, dirs...)
		dir = filepath.Dir(dir)
	}
	return dirs
}
