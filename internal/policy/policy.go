// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package policy loads and evaluates per-tool sandbox policies from YAML files.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the policy for a single tool invocation. Tool YAML files are
// fully self-contained — there is no defaults merging.
type Config struct {
	// Include lists tool names whose capability fields (network, filesystem,
	// environment) are unioned into this config at load time. Includes are
	// resolved at depth 1 — included tools' own include lists are ignored.
	Include          []string          `yaml:"include"`
	Network          NetworkConfig     `yaml:"network"`
	Filesystem       FilesystemConfig  `yaml:"filesystem"`
	Environment      EnvironmentConfig `yaml:"environment"`
	SubcommandBypass []string          `yaml:"subcommand_bypass"`
	Install          InstallConfig     `yaml:"install"`
	Args             ArgsConfig        `yaml:"args"`
	// Entrypoint overrides the program pshield execs inside the sandbox.
	// When set, Entrypoint[0] is resolved on the host PATH as the binary to run
	// and Entrypoint[1:] are fixed leading arguments placed ahead of the user's
	// toolArgs. This lets pshield sandbox tools that are shell functions rather
	// than binaries (e.g. nvm), which have no binary of their own to exec:
	//
	//   entrypoint: [bash, -c, 'source "$NVM_DIR/nvm.sh" && nvm "$@"', nvm]
	//
	// execs bash, re-establishes the shell function inside the sandbox, and
	// forwards the user's args as bash positional parameters ($1..). When empty
	// (the default) pshield execs the binary named by the profile. Like install,
	// args, and subcommand_bypass, entrypoint is tool-specific launch behavior
	// and is NOT inherited via include:.
	Entrypoint []string `yaml:"entrypoint"`
	// Share lists Linux namespaces that should NOT be unshared.
	// By default pshield unshares net, pid, uts, and ipc. A profile may list
	// uts and ipc (e.g. share: [ipc] for X11 shared-memory rendering). "net"
	// and "pid" are rejected here and allowed only from a registered
	// workspace: net lifts network enforcement, and pid leaves the sandbox no
	// isolation from the user's other processes.
	Share []string `yaml:"share"`
	// DBus configures D-Bus filtering via xdg-dbus-proxy.
	// When set, a filtered D-Bus socket is bind-mounted into the sandbox
	// instead of the real bus socket.
	DBus *DBusConfig `yaml:"dbus"`
	// ForwardSandboxToHost lists TCP ports that the sandboxed tool listens
	// on inside the sandbox; pshield-service exposes the same port numbers
	// on the host's 127.0.0.1 and relays each accepted connection through
	// a unix socket. Only unprivileged ports (1024-65535) are allowed.
	ForwardSandboxToHost []int `yaml:"forward_sandbox_to_host"`
	// ForwardHostToSandbox lists TCP ports that a host service listens on
	// at 127.0.0.1; pshield-bridge listens on the same port numbers inside
	// the sandbox and relays each accepted connection to pshield-service,
	// which dials the host service. Only unprivileged ports (1024-65535)
	// are allowed.
	ForwardHostToSandbox []int `yaml:"forward_host_to_sandbox"`
	// ProxyTools names proxy-tool files (proxy/<name>.yaml in the config or
	// share dir, see ProxyTool) whose generated files wire a family of
	// clients to pshield's proxy, e.g. [ssh]. Unioned by include: and
	// settable from a workspace; resolved by the launcher (ApplyProxyTools).
	ProxyTools []string `yaml:"proxy_tools"`
	// StopTimeout bounds how long the sandbox may keep running after pshield
	// is asked to stop (Ctrl-C, SIGTERM, SIGHUP, SIGQUIT): a Go duration such
	// as "90s" or "5m", between MinStopTimeout and MaxStopTimeout. When it
	// runs out, pshield kills every process in the sandbox. Empty means the
	// site default (config.yaml stop_timeout, else DefaultStopTimeout). Like
	// entrypoint, it is launch behavior and is NOT inherited via include:.
	StopTimeout string `yaml:"stop_timeout"`
}

// Stop deadline bounds; see Config.StopTimeout.
const (
	DefaultStopTimeout = time.Minute
	MinStopTimeout     = time.Second
	MaxStopTimeout     = time.Hour
)

// ParseStopTimeout parses a stop_timeout value; "" yields 0 (unset).
func ParseStopTimeout(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("stop_timeout %q: want a duration such as \"90s\" or \"5m\"", s)
	}
	if d < MinStopTimeout || d > MaxStopTimeout {
		return 0, fmt.Errorf("stop_timeout %q: must be between %s and %s", s, MinStopTimeout, MaxStopTimeout)
	}
	return d, nil
}

// StopTimeout returns the stop deadline for a run: the profile's value, else
// the site default, else DefaultStopTimeout. Both are validated at load.
func StopTimeout(profile, site string) time.Duration {
	for _, s := range []string{profile, site} {
		if d, err := ParseStopTimeout(s); err == nil && d > 0 {
			return d
		}
	}
	return DefaultStopTimeout
}

// ArgsConfig holds rules for injecting extra arguments into tool invocations.
type ArgsConfig struct {
	ForcedAppend []ForcedAppendRule `yaml:"forced_append"`
}

// ForcedAppendRule injects args into matching tool invocations.
//
// Matching is evaluated in this order:
//  1. Subcommands — if non-empty, the first positional arg in toolArgs must
//     match one of the listed names (flags before the subcommand are skipped).
//  2. When — if non-empty, a Go regex matched against strings.Join(toolArgs, " ").
//     Both Subcommands and When may be set; both must match.
//  3. SkipIfPresent — if the named flag is already in toolArgs the rule is
//     suppressed (covers --flag and --flag=value forms).
//
// Append entries are Go text/template strings with the functions of
// templateFuncsAt (days_ago, env). Templates are validated at policy load time.
type ForcedAppendRule struct {
	Subcommands   []string `yaml:"subcommands"`     // exact match against first positional arg
	When          string   `yaml:"when"`            // Go regex against joined toolArgs
	SkipIfPresent string   `yaml:"skip_if_present"` // flag prefix; suppresses rule if found
	Append        []string `yaml:"append"`          // args to inject; text/template evaluated
}

// InstallConfig controls how pshield integrates with the shell for this tool.
// The default method is "alias", which adds an alias to ~/.bashrc.
// For a shell function backed by a binary whose code never resets the
// variable, use method "exe_var": pshield creates a shim symlink to its own
// binary and exports the binary-path variable (Var) to point at it, leaving
// the shell function intact. Method "function" wraps the shell function
// itself (conda, nvm).
type InstallConfig struct {
	// Method is "alias" (default), "exe_var", or "function".
	Method string `yaml:"method"`
	// Var is the environment variable to export for the exe_var method.
	// Required when Method is "exe_var".
	Var string `yaml:"var"`
	// Function is the verbatim shell block emitted into ~/.bashrc for the
	// "function" method. It is used for tools that are themselves shell
	// functions (e.g. nvm) and whose invocations cannot be routed through a
	// simple alias or exe_var shim: the block typically redefines the shell
	// function so that network-touching subcommands dispatch to `pshield run`
	// while shell-level operations stay in the calling shell. Required when
	// Method is "function"; emitted as-is (may span multiple lines).
	Function string `yaml:"function"`
}

// NetworkConfig controls which outbound connections are permitted.
// The underlying network namespace provides default-deny; allow entries
// are the only way to reach the outside world.
// Each entry names a protocol, a host, and its ports, e.g.
// "tcp://*.npmjs.org:443", "tcp://10.0.0.0/8:[80,443]", "udp://[2001:db8::1]:53";
// see NetRule for the full syntax.
type NetworkConfig struct {
	Allow []string `yaml:"allow"`
	// KeepProxyEnvOnShareNet only takes effect when share: [net] is set
	// (which itself can only be introduced via a registered workspace).
	// When true, the bridge is launched, proxy.sock is bind-mounted, and
	// HTTP_PROXY/HTTPS_PROXY are injected into the sandbox even though the
	// netns is shared with the host. Tools that respect HTTP_PROXY route
	// through pshield-service (and appear in the audit log); tools that
	// bypass it (e.g. `curl -x ...`, raw sockets) reach the host network
	// directly. Default false: shared netns means no enforcement at all.
	KeepProxyEnvOnShareNet bool `yaml:"keep_proxy_env_on_share_net"`
}

// FilesystemConfig declares read-write and read-only bind mounts.
// bwrap starts with an empty root; only explicitly mounted paths exist
// inside the sandbox. Each entry is a Mount, which may be a scalar path
// (host == sandbox) or a {host, sandbox} remap — see Mount.
type FilesystemConfig struct {
	RW      []Mount `yaml:"rw"`
	RO      []Mount `yaml:"ro"`
	DevBind []Mount `yaml:"dev_bind"`
}

// DBusConfig configures D-Bus filtering via xdg-dbus-proxy.
// When present, pshield launches xdg-dbus-proxy with the specified filter
// rules and bind-mounts the filtered socket into the sandbox.
type DBusConfig struct {
	Session *DBusBusConfig `yaml:"session"`
	System  *DBusBusConfig `yaml:"system"`
}

// DBusBusConfig holds filter rules for a single D-Bus bus (session or system).
type DBusBusConfig struct {
	// Talk lists interfaces the sandboxed app can send to and receive from.
	Talk []string `yaml:"talk"`
	// See lists interfaces the sandboxed app can see (introspect) but not call.
	See []string `yaml:"see"`
	// Call lists specific method calls the app can make (e.g. "org.freedesktop.portal.OpenURI.OpenURI").
	Call []string `yaml:"call"`
}

// EnvironmentConfig controls which host environment variables reach the sandbox.
// Allow entries support glob patterns (e.g. "NODE_*"). Variables not matched
// by any allow entry are not passed in; the sandbox always starts with --clearenv.
// Overwrite entries set variables to specific values inside the sandbox,
// regardless of the host's value. Values are Go text/template strings with the
// functions of templateFuncsAt (days_ago, env); $VAR is not expanded.
// Overwrite keys need not appear in allow.
type EnvironmentConfig struct {
	Allow     []string          `yaml:"allow"`
	Overwrite map[string]string `yaml:"overwrite"`
}

// ProxyConfig holds upstream proxy settings for pshield-service.
//
// Socks5Proxy and HTTPProxy are mutually exclusive — at most one upstream proxy
// protocol may be configured. When both are empty, pshield-service uses no
// upstream proxy and dials allowed targets directly.
type ProxyConfig struct {
	// Socks5Proxy is the upstream SOCKS5 proxy address (host:port or socks5://host:port).
	Socks5Proxy string `yaml:"socks5_proxy"`
	// HTTPProxy is the upstream HTTP proxy address (host:port or http://host:port)
	// reached via the CONNECT method. Mutually exclusive with Socks5Proxy.
	HTTPProxy string `yaml:"http_proxy"`
	// NoProxy is a comma-separated list of hosts that bypass the upstream
	// proxy. Sandboxes do not see it: their NO_PROXY is always
	// 127.0.0.1,localhost.
	NoProxy string `yaml:"no_proxy"`
}

// FilesystemAppendConfig holds site-wide filesystem paths appended to every
// tool policy's ro and rw mount lists. Useful for mounting shared resources
// (e.g. corporate CA certificates, site-wide pip cache) into every sandbox
// without editing each tool's YAML.
type FilesystemAppendConfig struct {
	// RWAppend entries are appended to every tool policy's filesystem.rw list.
	RWAppend []string `yaml:"rw_append"`
	// ROAppend entries are appended to every tool policy's filesystem.ro list.
	ROAppend []string `yaml:"ro_append"`
}

// PwdConfig holds the $PWD allow/deny policy from config.yaml.
// It is managed by "pshield pwd allow" and "pshield pwd deny".
type PwdConfig struct {
	// Allow lists directories tools are permitted to run from (subpath match).
	Allow []string `yaml:"allow"`
	// Deny lists directories that are blocked regardless of allow entries:
	// an exact path, or a glob that MatchDenyGlob matches.
	Deny []string `yaml:"deny"`
}

// DefaultsConfig holds site-wide settings read from config.yaml.
// It is intentionally separate from per-tool Config — tool YAMLs never
// inherit or override these values.
type DefaultsConfig struct {
	Proxy ProxyConfig `yaml:"proxy"`
	// Filesystem holds site-wide paths appended to every tool's ro/rw lists.
	Filesystem FilesystemAppendConfig `yaml:"filesystem"`
	// Pwd holds the $PWD allow/deny policy (gates where pshield may run).
	Pwd PwdConfig `yaml:"pwd"`
	// Workspaces lists registered project roots. When pshield runs under one
	// of these, it loads per-project overrides from <root>/.pshield/config.yaml.
	// Managed by "pshield workspace add" / "pshield workspace remove".
	Workspaces []string `yaml:"workspaces"`
	// Debug enables verbose output from pshield: resolved profile path,
	// full bwrap command, and a reminder of how to view network logs.
	Debug bool `yaml:"debug"`
	// StopTimeout is the site-wide default for a profile's stop_timeout.
	StopTimeout string `yaml:"stop_timeout"`
	// WorkspaceHooks set to false disables the commands[].hooks of every
	// workspace: a matching rule with hooks refuses to launch. Unset means
	// enabled (each rule still needs approval).
	WorkspaceHooks *bool `yaml:"workspace_hooks,omitempty"`
	// HooksApproved maps a registered workspace root to its approved hook
	// rules. Managed by "pshield workspace hooks allow".
	HooksApproved map[string][]HookApproval `yaml:"hooks_approved,omitempty"`
	// WorkspaceActions set to false disables every workspace's actions: on
	// this machine, approved or not; a command granted one does not launch.
	WorkspaceActions *bool `yaml:"workspace_actions,omitempty"`
	// ActionsApproved maps a registered workspace root to its approved
	// actions. Rule is Config.ActionHash; managed by "workspace actions allow".
	ActionsApproved map[string][]HookApproval `yaml:"actions_approved,omitempty"`
	// ActionCopiesKept is how many earlier approved copies of each action
	// stay in the store after a new approval, so an action already running
	// can still load its helpers. Unset: DefaultActionCopiesKept.
	ActionCopiesKept *int `yaml:"action_copies_kept,omitempty"`
}

// HookApproval records one approved commands[] rule with hooks: the hash of
// its definition and of each file in its lock set (path relative to the
// workspace root). The hooks run only while both still match.
type HookApproval struct {
	Rule  string            `yaml:"rule"`
	Files map[string]string `yaml:"files,omitempty"`
}

// HooksEnabled reports whether workspace hooks may run at all.
func (d *DefaultsConfig) HooksEnabled() bool {
	return d.WorkspaceHooks == nil || *d.WorkspaceHooks
}

// DefaultActionCopiesKept is action_copies_kept when it is unset.
const DefaultActionCopiesKept = 3

// ActionCopiesToKeep returns action_copies_kept or its default.
func (d *DefaultsConfig) ActionCopiesToKeep() int {
	if d.ActionCopiesKept == nil {
		return DefaultActionCopiesKept
	}
	return *d.ActionCopiesKept
}

// ActionsEnabled reports whether workspace actions may run at all.
func (d *DefaultsConfig) ActionsEnabled() bool {
	return d.WorkspaceActions == nil || *d.WorkspaceActions
}

// LoadDefaults reads proxy settings from config.yaml in configDir.
// A missing file is not an error — returns an empty DefaultsConfig.
func LoadDefaults(configDir string) (*DefaultsConfig, error) {
	p := filepath.Join(configDir, "config.yaml")
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &DefaultsConfig{}, nil
		}
		return nil, fmt.Errorf("load config.yaml: %w", err)
	}
	var cfg DefaultsConfig
	if err := decodeStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config.yaml: %w", err)
	}
	if cfg.Proxy.Socks5Proxy != "" && cfg.Proxy.HTTPProxy != "" {
		return nil, fmt.Errorf("config.yaml proxy: socks5_proxy and http_proxy are mutually exclusive; set at most one")
	}
	for _, pattern := range cfg.Pwd.Deny {
		if err := ValidateDenyPattern(os.ExpandEnv(pattern)); err != nil {
			return nil, fmt.Errorf("config.yaml pwd.deny: invalid pattern %q: %w", pattern, err)
		}
	}
	for _, l := range []struct {
		label string
		paths []string
	}{{"filesystem.rw_append", cfg.Filesystem.RWAppend}, {"filesystem.ro_append", cfg.Filesystem.ROAppend}} {
		for _, p := range l.paths {
			if HasProjectToken(p) {
				return nil, fmt.Errorf("config.yaml %s: %q uses a project token, which is only valid in a tool profile or a registered workspace's .pshield/config.yaml", l.label, p)
			}
		}
	}
	for i, root := range cfg.Workspaces {
		if !filepath.IsAbs(root) {
			return nil, fmt.Errorf("config.yaml workspaces[%d]: %q is not an absolute path", i, root)
		}
		cfg.Workspaces[i] = filepath.Clean(root)
	}
	if cfg.ActionCopiesKept != nil && *cfg.ActionCopiesKept < 0 {
		return nil, fmt.Errorf("config.yaml action_copies_kept: %d must not be negative", *cfg.ActionCopiesKept)
	}
	if _, err := ParseStopTimeout(cfg.StopTimeout); err != nil {
		return nil, fmt.Errorf("config.yaml %w", err)
	}
	return &cfg, nil
}

// Load reads the tool-specific YAML policy from configDir only.
// Tool YAMLs are fully self-contained. Tool name must not contain path separators.
func Load(configDir, toolName string) (*Config, error) {
	cfg, _, err := Resolve(configDir, "", toolName)
	return cfg, err
}

// profileExts lists the filename extensions recognised for tool profiles, in
// preference order. ".yaml" is canonical; ".yml" is accepted as an equivalent
// alias so a profile may be named either way and still resolve, be included,
// and be discovered by alias management. All vendor profiles use ".yaml".
var profileExts = []string{".yaml", ".yml"}

// ProfileBaseName reports whether filename (a bare filename, not a path) is a
// tool-profile file by its extension, and if so returns the tool name with the
// extension stripped. It is the single source of truth for which extensions
// count as a profile, shared by profile discovery in other packages.
func ProfileBaseName(filename string) (string, bool) {
	for _, ext := range profileExts {
		if strings.HasSuffix(filename, ext) {
			return strings.TrimSuffix(filename, ext), true
		}
	}
	return "", false
}

// profileName derives the tool name from a profile file path by stripping a
// recognised profile extension. If the path carries no recognised extension the
// base name is returned unchanged.
func profileName(path string) string {
	if name, ok := ProfileBaseName(filepath.Base(path)); ok {
		return name
	}
	return filepath.Base(path)
}

// resolveProfileInDir looks for "<name><ext>" in dir for each recognised
// profile extension and returns the first that loads. A parse error on a file
// that exists is returned immediately (not masked as not-found), so a malformed
// profile is surfaced rather than silently falling through to another extension
// or directory. When no candidate exists it returns an os.IsNotExist error
// referencing the canonical (.yaml) candidate, so callers can fall back.
func resolveProfileInDir(dir, name string) (*Config, string, error) {
	var notExist error
	for _, ext := range profileExts {
		p := filepath.Join(dir, name+ext)
		cfg, err := loadFile(p)
		if err == nil {
			return cfg, p, nil
		}
		if !os.IsNotExist(err) {
			return nil, p, err
		}
		if notExist == nil {
			notExist = err
		}
	}
	return nil, filepath.Join(dir, name+profileExts[0]), notExist
}

// Resolve loads a tool-specific YAML policy, checking configDir first and
// falling back to shareDir if not found there (and shareDir is non-empty).
// Both ".yaml" and ".yml" are accepted (configDir is searched for both before
// falling back to shareDir). Returns the config and the path it was loaded from
// (for logging). Tool name must not contain path separators (validated here).
func Resolve(configDir, shareDir, toolName string) (*Config, string, error) {
	if err := validateToolName(toolName); err != nil {
		return nil, "", err
	}
	cfg, p, err := resolveProfileInDir(configDir, toolName)
	if err != nil && os.IsNotExist(err) && shareDir != "" {
		cfg, p, err = resolveProfileInDir(shareDir, toolName)
	}
	if err != nil {
		return nil, "", err
	}
	if err := resolveIncludes(cfg, configDir, shareDir); err != nil {
		return nil, "", fmt.Errorf("resolve %q: %w", toolName, err)
	}
	if err := CheckPortOverlap(cfg.ForwardSandboxToHost, cfg.ForwardHostToSandbox); err != nil {
		return nil, "", fmt.Errorf("resolve %q: %w", toolName, err)
	}
	return cfg, p, nil
}

// LoadProfile loads a policy by profile, which may be either:
//   - a file path (contains "/") — loaded directly
//   - a tool name (no "/") — resolved via Resolve(configDir, shareDir, profile)
//
// Returns the Config, the derived tool name (used for token labelling and logging),
// and the resolved profile file path.
func LoadProfile(configDir, shareDir, profile string) (*Config, string, string, error) {
	if strings.Contains(profile, "/") {
		toolName := profileName(profile)
		// pshield-service refuses a token labelled with an invalid name, so
		// such a sandbox would start and then lose every connection.
		if err := validateToolName(toolName); err != nil {
			return nil, "", "", fmt.Errorf("load profile %q: %w", profile, err)
		}
		cfg, err := loadFile(profile)
		if err != nil {
			return nil, "", "", fmt.Errorf("load profile %q: %w", profile, err)
		}
		if err := resolveIncludes(cfg, configDir, shareDir); err != nil {
			return nil, "", "", fmt.Errorf("load profile %q: %w", profile, err)
		}
		if err := CheckPortOverlap(cfg.ForwardSandboxToHost, cfg.ForwardHostToSandbox); err != nil {
			return nil, "", "", fmt.Errorf("load profile %q: %w", profile, err)
		}
		return cfg, toolName, profile, nil
	}
	cfg, p, err := Resolve(configDir, shareDir, profile)
	if err != nil {
		return nil, "", "", err
	}
	return cfg, profile, p, nil
}

// CheckPortOverlap returns an error if any port appears in both
// forward_sandbox_to_host and forward_host_to_sandbox. The same port number
// cannot have two listeners on the sandbox's 127.0.0.1: forward_sandbox_to_host
// expects the sandboxed tool itself to listen there, while
// forward_host_to_sandbox has pshield-bridge listen there to relay outbound
// to the host.
func CheckPortOverlap(sandboxToHost, hostToSandbox []int) error {
	if len(sandboxToHost) == 0 || len(hostToSandbox) == 0 {
		return nil
	}
	first := make(map[int]bool, len(sandboxToHost))
	for _, p := range sandboxToHost {
		first[p] = true
	}
	for _, p := range hostToSandbox {
		if first[p] {
			return fmt.Errorf("port %d appears in both forward_sandbox_to_host and forward_host_to_sandbox", p)
		}
	}
	return nil
}

// CheckNet decides whether proto://host:port is permitted by network.allow
// (host is a bare hostname or IP literal). Entries were validated at load
// time, so a parse error here means the list was modified afterwards and is
// treated as a deny. The network namespace provides the underlying
// default-deny guarantee.
func (c *Config) CheckNet(proto, host string, port int) NetVerdict {
	rules, err := ParseNetRules(c.Network.Allow)
	if err != nil {
		return NetVerdict{Detail: DetailNotInAllowlist}
	}
	return CheckNet(rules, proto, host, port)
}

// IsSubcommandBypassed reports whether toolArgs match any subcommand_bypass
// pattern. Each pattern is a Go regular expression matched against the full
// argument string (toolArgs joined with spaces). Matching bypasses the sandbox
// entirely: pshield execs the real binary directly without bwrap, token
// generation, or proxy involvement.
//
// Patterns are validated at policy load time; invalid entries are never
// reached here.
func (c *Config) IsSubcommandBypassed(toolArgs []string) bool {
	if len(toolArgs) == 0 {
		return false
	}
	joined := strings.Join(toolArgs, " ")
	for _, pattern := range c.SubcommandBypass {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue // validated at load time; should not happen
		}
		if re.MatchString(joined) {
			return true
		}
	}
	return false
}

// IsEnvAllowed reports whether varName should be passed into the sandbox.
// Allow entries support glob patterns (e.g. "NODE_*", "*").
// Returns false if no allow entry matches; the sandbox starts with --clearenv.
func (c *Config) IsEnvAllowed(varName string) bool {
	for _, pattern := range c.Environment.Allow {
		if matched, _ := path.Match(pattern, varName); matched {
			return true
		}
	}
	return false
}

// decodeStrict decodes YAML into v, refusing keys v does not have. Policy is
// default-deny, so most typos only lose access, but some fail open: a
// misspelled pwd.deny would silently leave the deny list empty. An empty
// document is fine.
func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

// loadFile loads a required YAML config file. Returns an error if the file does not exist.
func loadFile(p string) (*Config, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := decodeStrict(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	for _, pattern := range cfg.SubcommandBypass {
		if _, err := regexp.Compile(pattern); err != nil {
			return nil, fmt.Errorf("parse %q: subcommand_bypass pattern %q: %w", p, pattern, err)
		}
	}
	for i, rule := range cfg.Args.ForcedAppend {
		if rule.When != "" {
			if _, err := regexp.Compile(rule.When); err != nil {
				return nil, fmt.Errorf("parse %q: args.forced_append[%d].when %q: %w", p, i, rule.When, err)
			}
		}
		for _, tmplStr := range rule.Append {
			if err := ValidateTemplate(tmplStr); err != nil {
				return nil, fmt.Errorf("parse %q: args.forced_append[%d] template %q: %w", p, i, tmplStr, err)
			}
		}
	}
	switch cfg.Install.Method {
	case "", "alias":
		// valid; no further checks needed
	case "exe_var":
		if cfg.Install.Var == "" {
			return nil, fmt.Errorf("parse %q: install.method is exe_var but install.var is empty", p)
		}
	case "function":
		if strings.TrimSpace(cfg.Install.Function) == "" {
			return nil, fmt.Errorf("parse %q: install.method is function but install.function is empty", p)
		}
	default:
		return nil, fmt.Errorf("parse %q: install.method %q is invalid (must be \"alias\", \"exe_var\", or \"function\")", p, cfg.Install.Method)
	}
	if err := checkProfileProjectPaths(cfg.Filesystem); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	for _, name := range cfg.ProxyTools {
		if err := validateToolName(name); err != nil {
			return nil, fmt.Errorf("parse %q: proxy_tools: %q: %w", p, name, err)
		}
	}
	for i, entry := range cfg.Network.Allow {
		if _, err := ParseNetRule(entry); err != nil {
			return nil, fmt.Errorf("parse %q: network.allow[%d]: %w", p, i, err)
		}
	}
	if err := CheckMountKinds(cfg.Filesystem); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	// An entrypoint override must at least name the binary to exec.
	if len(cfg.Entrypoint) > 0 && strings.TrimSpace(cfg.Entrypoint[0]) == "" {
		return nil, fmt.Errorf("parse %q: entrypoint[0] (the executable) must not be empty", p)
	}
	// Validate share entries.
	validNamespaces := map[string]bool{"uts": true, "ipc": true}
	for _, ns := range cfg.Share {
		if ns == "net" {
			return nil, fmt.Errorf("parse %q: share: \"net\" is not allowed — network namespace isolation is required for pshield's enforcement model", p)
		}
		if ns == "pid" {
			return nil, fmt.Errorf("parse %q: share: \"pid\" is only allowed in a registered workspace's .pshield/config.yaml: "+
				"the host PID namespace leaves the sandbox no isolation from your other processes (it can read their "+
				"command lines, on many systems their environment and files through /proc, and signal them)", p)
		}
		if !validNamespaces[ns] {
			return nil, fmt.Errorf("parse %q: share: unknown namespace %q (valid: uts, ipc)", p, ns)
		}
	}
	for _, port := range cfg.ForwardSandboxToHost {
		if port < 1024 || port > 65535 {
			return nil, fmt.Errorf("parse %q: forward_sandbox_to_host: %d is out of range (1024-65535)", p, port)
		}
	}
	for _, port := range cfg.ForwardHostToSandbox {
		if port < 1024 || port > 65535 {
			return nil, fmt.Errorf("parse %q: forward_host_to_sandbox: %d is out of range (1024-65535)", p, port)
		}
	}
	if err := CheckPortOverlap(cfg.ForwardSandboxToHost, cfg.ForwardHostToSandbox); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	if _, err := ParseStopTimeout(cfg.StopTimeout); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	// Validate environment.overwrite templates.
	for key, tmplStr := range cfg.Environment.Overwrite {
		if err := CheckOverwriteKey(key); err != nil {
			return nil, fmt.Errorf("parse %q: environment.overwrite: %w", p, err)
		}
		if err := ValidateOverwriteTemplate(tmplStr); err != nil {
			return nil, fmt.Errorf("parse %q: environment.overwrite[%q] template %q: %w", p, key, tmplStr, err)
		}
	}
	return &cfg, nil
}

// EvaluateForcedArgs evaluates all matching forced_append rules against
// toolArgs and returns the args to be appended to the tool invocation.
// now is used as the reference point for date template functions.
func (c *Config) EvaluateForcedArgs(toolArgs []string, now time.Time) ([]string, error) {
	var result []string
	funcs := templateFuncsAt(now)
	for _, rule := range c.Args.ForcedAppend {
		// 1. Subcommand filter.
		if len(rule.Subcommands) > 0 {
			sub := firstPositional(toolArgs)
			matched := false
			for _, s := range rule.Subcommands {
				if s == sub {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		// 2. Regex filter.
		if rule.When != "" {
			re := regexp.MustCompile(rule.When) // validated at load time
			if !re.MatchString(strings.Join(toolArgs, " ")) {
				continue
			}
		}
		// 3. Skip if flag already present (--flag or --flag=value).
		if rule.SkipIfPresent != "" {
			found := false
			for _, a := range toolArgs {
				if a == rule.SkipIfPresent || strings.HasPrefix(a, rule.SkipIfPresent+"=") {
					found = true
					break
				}
			}
			if found {
				continue
			}
		}
		// Evaluate templates and collect args.
		for _, tmplStr := range rule.Append {
			t, err := template.New("").Funcs(funcs).Parse(tmplStr)
			if err != nil {
				return nil, fmt.Errorf("evaluate forced arg template %q: %w", tmplStr, err)
			}
			var buf bytes.Buffer
			if err := t.Execute(&buf, nil); err != nil {
				return nil, fmt.Errorf("execute forced arg template %q: %w", tmplStr, err)
			}
			result = append(result, buf.String())
		}
	}
	return result, nil
}

// EvaluateEnvOverwrites evaluates all environment.overwrite templates with
// the content functions (ContentFuncs), so a value can name the proxy, using
// p.Now as the reference point for date functions. Returns a map of variable
// names to their evaluated values, and the names left out because their
// value uses the proxy and the run has none (ErrNoProxy). Returns
// (nil, nil, nil) when there are no overwrites.
func (c *Config) EvaluateEnvOverwrites(p ContentParams) (map[string]string, []string, error) {
	if len(c.Environment.Overwrite) == 0 {
		return nil, nil, nil
	}
	result := make(map[string]string, len(c.Environment.Overwrite))
	var skipped []string
	funcs := ContentFuncs(p)
	// Sort keys for deterministic output.
	keys := make([]string, 0, len(c.Environment.Overwrite))
	for k := range c.Environment.Overwrite {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		tmplStr := c.Environment.Overwrite[key]
		t, err := template.New("").Funcs(funcs).Parse(tmplStr)
		if err != nil {
			return nil, nil, fmt.Errorf("evaluate env overwrite %q template %q: %w", key, tmplStr, err)
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, nil); err != nil {
			if errors.Is(err, ErrNoProxy) {
				skipped = append(skipped, key)
				continue
			}
			return nil, nil, fmt.Errorf("execute env overwrite %q template %q: %w", key, tmplStr, err)
		}
		result[key] = buf.String()
	}
	return result, skipped, nil
}

// firstPositional returns the first non-flag argument in args, which is
// conventionally the subcommand. All args starting with "-" are skipped,
// including --flag=value forms.
//
// Limitation: for space-separated value-taking flags (e.g. --workspace foo),
// the value token is not distinguishable from a subcommand without tool-specific
// knowledge, so "foo" would be returned rather than the subcommand that follows.
// In practice, npm global flags preceding a subcommand are almost always boolean
// (--verbose, --silent) or use the --flag=value form, so this heuristic is
// correct for the vast majority of npm invocations. Use the `when` regex field
// for tools where this edge case arises.
func firstPositional(args []string) string {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			return arg
		}
	}
	return ""
}

// templateFuncsAt returns the functions every pshield template has
// (environment.overwrite values, forced_append args, content mounts; the
// first and last add the proxy functions of ContentFuncs), using
// now as the reference time. Pass time.Time{} when only parsing (validation).
//
//	{{ days_ago N }}   the date N days before now, as YYYY-MM-DD
//	{{ env "NAME" }}   the host's value of NAME when pshield launches; an
//	                   unset NAME fails the launch rather than yielding ""
//
// env is how a value is built from the host environment: values are never
// $VAR-expanded, since "$" is ordinary in them (password hashes, PS1, JSON).
// It reads only the name it is given, which is no more than allowing that
// name in environment.allow.
func templateFuncsAt(now time.Time) template.FuncMap {
	return template.FuncMap{
		"days_ago": func(n int) string {
			return now.AddDate(0, 0, -n).Format("2006-01-02")
		},
		"env": hostEnv,
	}
}

func hostEnv(name string) (string, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return "", fmt.Errorf("environment variable %s is not set", name)
	}
	return v, nil
}

// ValidateTemplate parses a forced_append arg with the template functions, so
// a syntax error or an unknown function fails at load time.
func ValidateTemplate(s string) error {
	_, err := template.New("").Funcs(templateFuncsAt(time.Time{})).Parse(s)
	return err
}

// ValidateOverwriteTemplate parses an environment.overwrite value with the
// functions EvaluateEnvOverwrites gives it (the content functions).
func ValidateOverwriteTemplate(s string) error {
	_, err := template.New("").Funcs(ContentFuncs(ContentParams{})).Parse(s)
	return err
}

// LiteralTemplate returns a template that renders exactly s. env_file values
// share the environment.overwrite map with inline values but are literal
// text, so they are stored in this form: a "{{" in a dotenv value is then
// neither executed nor a parse error, and a dotenv file cannot call env.
func LiteralTemplate(s string) string {
	return "{{ " + strconv.Quote(s) + " }}"
}

// shellVarRef matches a $NAME or ${NAME} that a value starts with (or that
// follows "=", as in --prefix=$HOME/x), standing alone or followed by "/" or
// ":": the shapes of a path or PATH-list built from a variable. A "$" anywhere
// else ("\u:$PWD\$ ", "$2y$10$...", {"$schema": ...}) is far more often meant
// literally, and is not reported.
var shellVarRef = regexp.MustCompile(`(?:^|=)\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))(?:[/:]|$)`)

// ShellVarRef returns the variable name when s looks like it expects shell
// $VAR expansion (see shellVarRef), "" otherwise.
func ShellVarRef(s string) string {
	m := shellVarRef.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// ShellVarWarnings reports environment.overwrite values and forced_append args
// that look like they expect $VAR expansion, which pshield never does: the
// value reaches the tool with the "$" intact. The launcher prints them as
// warnings rather than refusing, because a literal "$NAME" can be intended.
func (c *Config) ShellVarWarnings() []string {
	var out []string
	keys := make([]string, 0, len(c.Environment.Overwrite))
	for k := range c.Environment.Overwrite {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := c.Environment.Overwrite[k]
		if name := ShellVarRef(v); name != "" {
			out = append(out, fmt.Sprintf("environment.overwrite.%s: %q is used literally (pshield does not expand $VAR); for the host's value write {{ env %q }}", k, v, name))
		}
	}
	for i, rule := range c.Args.ForcedAppend {
		for _, a := range rule.Append {
			if name := ShellVarRef(a); name != "" {
				out = append(out, fmt.Sprintf("args.forced_append[%d]: %q is used literally (pshield does not expand $VAR); for the host's value write {{ env %q }}", i, a, name))
			}
		}
	}
	return out
}

// resolveIncludes loads each included tool and unions its capability fields
// (network, filesystem, environment) into cfg. Includes are resolved at
// depth 1 only — included tools' own include lists are ignored. This prevents
// circular dependencies and keeps auditing simple.
func resolveIncludes(cfg *Config, configDir, shareDir string) error {
	for _, name := range cfg.Include {
		if err := validateToolName(name); err != nil {
			return fmt.Errorf("include %q: %w", name, err)
		}
		included, _, err := resolveProfileInDir(configDir, name)
		if err != nil && os.IsNotExist(err) && shareDir != "" {
			included, _, err = resolveProfileInDir(shareDir, name)
		}
		if err != nil {
			return fmt.Errorf("include %q: %w", name, err)
		}
		mergeIncluded(cfg, included)
	}
	return nil
}

// mergeIncluded unions capability fields from included into base.
// Merged: network, filesystem, environment, share, dbus, proxy_tools.
// Not inherited: install, args, subcommand_bypass, entrypoint, stop_timeout,
// forward_sandbox_to_host, forward_host_to_sandbox. Port forwarding is a
// per-tool deployment decision, not a transitive capability — the parent tool
// declares the ports it actually needs; entrypoint is how the parent tool
// itself is launched, meaningless to inherit from a sub-tool.
func mergeIncluded(base, included *Config) {
	base.Network.Allow = appendUnique(base.Network.Allow, included.Network.Allow...)
	base.ProxyTools = appendUnique(base.ProxyTools, included.ProxyTools...)
	if included.Network.KeepProxyEnvOnShareNet {
		base.Network.KeepProxyEnvOnShareNet = true
	}
	base.Filesystem.RW = appendUniqueMounts(base.Filesystem.RW, included.Filesystem.RW...)
	base.Filesystem.RO = appendUniqueMounts(base.Filesystem.RO, included.Filesystem.RO...)
	base.Filesystem.DevBind = appendUniqueMounts(base.Filesystem.DevBind, included.Filesystem.DevBind...)
	base.Environment.Allow = appendUnique(base.Environment.Allow, included.Environment.Allow...)
	base.Environment.Overwrite = mergeOverwriteMap(base.Environment.Overwrite, included.Environment.Overwrite)
	base.Share = appendUnique(base.Share, included.Share...)
	base.DBus = MergeDBus(base.DBus, included.DBus)
}

// mergeOverwriteMap merges included overwrite entries into base.
// Base values take priority on key conflict (base is the tool being run).
func mergeOverwriteMap(base, included map[string]string) map[string]string {
	if len(included) == 0 {
		return base
	}
	if base == nil {
		base = make(map[string]string, len(included))
	}
	for k, v := range included {
		if _, exists := base[k]; !exists {
			base[k] = v
		}
	}
	return base
}

// MergeDBus unions two DBusConfig values (include: and a workspace's
// append:). Either or both may be nil.
func MergeDBus(base, included *DBusConfig) *DBusConfig {
	if included == nil {
		return base
	}
	if base == nil {
		// Copy so the caller owns the result.
		dup := *included
		if included.Session != nil {
			s := *included.Session
			dup.Session = &s
		}
		if included.System != nil {
			s := *included.System
			dup.System = &s
		}
		return &dup
	}
	base.Session = mergeDBusBus(base.Session, included.Session)
	base.System = mergeDBusBus(base.System, included.System)
	return base
}

// mergeDBusBus unions two DBusBusConfig values (session or system).
func mergeDBusBus(base, included *DBusBusConfig) *DBusBusConfig {
	if included == nil {
		return base
	}
	if base == nil {
		dup := *included
		return &dup
	}
	base.Talk = appendUnique(base.Talk, included.Talk...)
	base.See = appendUnique(base.See, included.See...)
	base.Call = appendUnique(base.Call, included.Call...)
	return base
}

// appendUnique appends items to base, skipping duplicates.
func appendUnique(base []string, items ...string) []string {
	seen := make(map[string]bool, len(base))
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range items {
		if !seen[s] {
			base = append(base, s)
			seen[s] = true
		}
	}
	return base
}

func validateToolName(name string) error {
	if name == "" {
		return fmt.Errorf("tool name must not be empty")
	}
	for _, c := range name {
		if c == '/' || c == '\\' || c == '.' || c == '\x00' {
			return fmt.Errorf("tool name contains invalid character: %q", c)
		}
	}
	return nil
}
