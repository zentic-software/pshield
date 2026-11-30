// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package workspace resolves per-project configuration for pshield.
//
// A workspace is a project root registered in /etc/pshield/config.yaml under
// the top-level "workspaces:" list, managed by "pshield workspace add" and
// "pshield workspace remove". When pshield runs inside a registered workspace,
// it loads per-project overrides from <root>/.pshield/config.yaml (or
// config.yml) with a strict schema: two top-level sections (append,
// overwrite), each with a restricted set of fields (network, filesystem,
// environment, forward_sandbox_to_host, forward_host_to_sandbox, share,
// proxy_tools, dbus, actions), plus a commands: list of rules whose own
// append/overwrite pairs apply only to matching invocations (see CommandRule),
// an actions: map defining the host commands a section may grant (see
// Action), and an include: list of further files. Unknown keys are rejected
// at load time.
//
// Semantics:
//   - append: values are unioned into the profile's existing list (deduplicated).
//   - overwrite: values replace the profile's list entirely.
//
// The same field may not appear in both append and overwrite — that is a
// load-time error.
//
// The root file may list further files with include:, which LoadConfig merges
// as if they were one file (see mergeFiles).
//
// Discovery uses walk-up from the current working directory, selecting the
// closest registered ancestor (or cwd itself). Workspaces may nest: that
// closest root's config alone applies, whether or not other registered roots
// sit above or below it (configs are not inherited). Nesting is safe because the launcher
// protects every registered workspace's .pshield directory in every sandbox,
// not only the selected one (see sandbox.Options.Protected).
package workspace

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

// ConfigPath is the path relative to a workspace root where per-project
// overrides live. config.yml is accepted too (see RootConfigPath), and the
// root file may include further files from the same directory.
const ConfigPath = ".pshield/config.yaml"

// rootConfigNames are the names the root config file may have, preferred
// first. Both existing at once is an error rather than a preference, so a
// forgotten file next to the real one cannot mislead whoever reviews it.
var rootConfigNames = []string{"config.yaml", "config.yml"}

// ConfigDir is the directory relative to a workspace root that holds the
// per-project configuration.
const ConfigDir = ".pshield"

// Config holds the per-project overrides loaded from <root>/.pshield/config.yaml.
// Three top-level sections are supported (all optional): Append and Overwrite,
// which apply to every invocation in the workspace, and Commands, whose
// append/overwrite pairs apply only to matching invocations (see CommandRule).
// Unknown top-level keys are rejected at load time.
type Config struct {
	// Include names further files in <root>/.pshield/ whose sections are
	// merged into this one (see mergeFiles). Only the root file may set it.
	Include   []string      `yaml:"include"`
	Append    Section       `yaml:"append"`
	Overwrite Section       `yaml:"overwrite"`
	Commands  []CommandRule `yaml:"commands"`
	// Actions defines what sandboxed tools may ask to run on the host. A
	// section's actions: list grants them by name.
	Actions map[string]*Action `yaml:"actions"`

	path  string    // the file this was parsed from, for messages
	files []*Config // set by LoadConfig on a merged config: each file as parsed, root first
}

// Path returns the file c was parsed from: for a config from LoadConfig, the
// root config file (which need not exist).
func (c *Config) Path() string { return c.path }

// Files returns the files c was loaded from, each as parsed on its own: the
// root config file first, then its includes in order.
func (c *Config) Files() []*Config {
	if c.files != nil {
		return c.files
	}
	return []*Config{c}
}

// namedSection is a Section together with its location in the file, for
// error messages ("append", "commands[1].overwrite").
type namedSection struct {
	name string
	s    *Section
}

// sections returns every append/overwrite section in the file: the top-level
// pair, then each command rule's pair.
func (c *Config) sections() []namedSection {
	out := []namedSection{{"append", &c.Append}, {"overwrite", &c.Overwrite}}
	for i := range c.Commands {
		r := &c.Commands[i]
		out = append(out,
			namedSection{fmt.Sprintf("commands[%d].append", i), &r.Append},
			namedSection{fmt.Sprintf("commands[%d].overwrite", i), &r.Overwrite})
	}
	return out
}

// Section lists the fields that may be modified per-project. Only the
// fields below are permitted; unknown keys are rejected by the strict decoder.
//
// Share is a list of Linux namespaces the workspace lifts back to the host —
// including "net". Tool YAML profiles cannot set share: [net] (rejected at
// load time as a security invariant), but a registered workspace can opt
// itself in. Doing so disables pshield's network enforcement for that run:
// the sandbox inherits the host's network stack, no proxy.sock is bind-mounted,
// no pshield-bridge is launched, and HTTP_PROXY is not injected into the
// tool's environment. This is documented and gated behind workspace
// registration (which itself requires sudo).
type Section struct {
	Network              NetworkOverride     `yaml:"network"`
	Filesystem           FilesystemOverride  `yaml:"filesystem"`
	Environment          EnvironmentOverride `yaml:"environment"`
	ForwardSandboxToHost []int               `yaml:"forward_sandbox_to_host"`
	ForwardHostToSandbox []int               `yaml:"forward_host_to_sandbox"`
	Share                []string            `yaml:"share"`
	// ProxyTools enables proxy-tool files (policy.ProxyTool) per project,
	// e.g. [ssh]. They only generate files, so this widens nothing.
	ProxyTools []string `yaml:"proxy_tools"`
	// DBus is the profile's dbus: section per project. Under append: each
	// bus's talk/see/call lists are unioned (as include: does); under
	// overwrite: it replaces the profile's D-Bus policy as a whole, so
	// `dbus: {}` mounts no bus. Like a writable mount, a D-Bus grant can
	// reach outside the sandbox (org.freedesktop.systemd1 or a portal that
	// spawns processes runs commands on the host), which registration
	// already trusts the workspace with.
	DBus *policy.DBusConfig `yaml:"dbus"`
	// Actions grants actions defined in the top-level actions: map, by name.
	// Each grant is part of the action's approval (Config.ActionHash).
	Actions []string `yaml:"actions"`
}

// EnvironmentOverride is the subset of environment configuration that may be
// set per-project. Allow lists host env-var name globs to pass through into
// the sandbox; Overwrite sets variables to fixed values; EnvFile names one or
// more dotenv files whose lines feed BOTH targets — a "KEY=VALUE" line sets a
// value (Overwrite) and a bare "KEY" line passes the host's value through
// (Allow). A single env_file therefore expresses both intents without a mode
// flag.
//
// Honoring environment from a registered workspace is consistent with the
// trust model: an Overwrite value only mutates the sandboxed process's own
// environment (which the tool already controls) and cannot widen network,
// filesystem, forwarding, or share. The one new leak vector is Allow, which
// exposes additional host variables to the sandbox — no more dangerous than
// network.allow (already workspace-settable) and gated behind the same
// registration. An inline Overwrite value may read one named host variable
// with {{ env "NAME" }}, which exposes no more than allowing NAME; env_file
// values are literal and cannot. As a guard, a bare "*" (match-every-variable)
// is rejected from a workspace allow list; specific names and scoped globs
// (APP_*) are permitted.
type EnvironmentOverride struct {
	Allow     []string          `yaml:"allow"`
	Overwrite map[string]string `yaml:"overwrite"`
	EnvFile   StringList        `yaml:"env_file"`
}

// StringList unmarshals either a single scalar string or a sequence of
// strings, preserving order. It lets env_file accept both "dev.env" and
// ["base.env", "dev.env"] (for a list, later files override earlier ones on
// key conflict), and commands[].match both one pattern and a list.
type StringList []string

// UnmarshalYAML accepts a scalar string or a sequence of strings.
func (s *StringList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var v string
		if err := node.Decode(&v); err != nil {
			return err
		}
		*s = StringList{v}
		return nil
	case yaml.SequenceNode:
		var v []string
		if err := node.Decode(&v); err != nil {
			return err
		}
		*s = v
		return nil
	default:
		return fmt.Errorf("expected a string or a list of strings")
	}
}

// FilesystemOverride is the subset of policy.FilesystemConfig that may be set
// per-project: read-write, read-only, and device bind mounts. Under append
// each list is unioned into the profile's; under overwrite it replaces it.
//
// This is safe to honor from a committed, in-repo config because honoring it
// at all requires the workspace to be registered (sudo pshield workspace add,
// itself gated on pwd.allow), and during a run <root>/.pshield/ is ro-bound
// into the sandbox (CheckFilesystemMounts additionally rejects any entry that
// targets it), so a sandboxed tool can neither author nor mutate the config
// that governs it. Workspace-supplied mounts are still subject to pwd.deny via
// sandbox.CheckMountDeny, which runs after Apply.
type FilesystemOverride struct {
	RW      []policy.Mount `yaml:"rw"`
	RO      []policy.Mount `yaml:"ro"`
	DevBind []policy.Mount `yaml:"dev_bind"`
}

// ExpandProjectRoot replaces policy.ProjectRootToken ("{project_root}") in p
// with the absolute workspace root. It runs before any $VAR/~ expansion; the
// token uses curly braces (not $VAR form) so os.ExpandEnv never touches it.
// The result is not cleaned here: "{project_root}/../x" is only meaningful
// once root is substituted, and the mount code cleans the expanded path.
func ExpandProjectRoot(p, root string) string {
	// {project_root|$PWD} first: in a workspace the root is always known, so
	// it is the root too.
	p = strings.ReplaceAll(p, policy.ProjectRootOrPWDToken, root)
	return strings.ReplaceAll(p, policy.ProjectRootToken, root)
}

// ResolveProjectRoot substitutes the workspace root for {project_root} in
// every per-project filesystem entry (host and sandbox side, every section
// including command rules),
// so a committed config can name paths relative to the project without
// hardcoding where it is checked out — including paths outside it, such as
// "{project_root}/../.git/modules/<name>" for a git submodule. Call it once,
// right after LoadConfig and before CheckFilesystemMounts/Apply. Mounts that
// resolve outside the workspace are still bounded by pwd.deny, which
// sandbox.CheckMountDeny checks against the cleaned, symlink-resolved path.
func (c *Config) ResolveProjectRoot(root string) {
	for _, ns := range c.sections() {
		fs := &ns.s.Filesystem
		for _, list := range []*[]policy.Mount{&fs.RW, &fs.RO, &fs.DevBind} {
			for i := range *list {
				m := &(*list)[i]
				if list != &fs.DevBind {
					markProjectPath(m, root)
				}
				m.Host = ExpandProjectRoot(m.Host, root)
				m.Sandbox = ExpandProjectRoot(m.Sandbox, root)
			}
		}
	}
}

// markProjectPath marks a same-path mount inside the project (a token, then
// no "..") so the launcher opens it from the root without following symlinks
// (sandbox.OpenProjectPath): the sandbox can write the project, so a link
// planted there must not choose what a later run mounts. A path that leaves
// the project, such as a submodule's gitdir, keeps the plain resolution.
func markProjectPath(m *policy.Mount, root string) {
	if m.IsContent || m.IsRemap() {
		return
	}
	for _, t := range []string{policy.ProjectRootOrPWDToken, policy.ProjectRootToken} {
		rest, ok := strings.CutPrefix(m.Host, t)
		if !ok {
			continue
		}
		if rel, err := policy.ProjectRel(rest); err == nil {
			m.ProjectBase, m.ProjectRel = root, rel
		}
		return
	}
}

// NetworkOverride is the restricted subset of policy.NetworkConfig that may
// be overridden per-project. Allow is treated as a list (append unions,
// overwrite replaces) and uses the profile's tcp://|udp://HOST:PORTS syntax.
// KeepProxyEnvOnShareNet is a scalar bool: only valid under overwrite —
// appearing under append is rejected at load time.
type NetworkOverride struct {
	Allow                  []string `yaml:"allow"`
	KeepProxyEnvOnShareNet *bool    `yaml:"keep_proxy_env_on_share_net"`
}

// FindRoot walks up from cwd and returns the closest registered workspace
// root that is an ancestor of (or equal to) cwd. Returns "" if none match.
// Roots are compared after filepath.Clean. cwd is tried both as given and with
// symlinks resolved (registration stores the real path, while os.Getwd
// reports the shell's spelling, e.g. /home/u for a /var/home/u checkout), and
// the closer of the two matches wins.
func FindRoot(cwd string, roots []string) string {
	best := findRoot(cwd, roots)
	if real, err := filepath.EvalSymlinks(cwd); err == nil {
		if r := findRoot(real, roots); len(r) > len(best) {
			best = r
		}
	}
	return best
}

func findRoot(cwd string, roots []string) string {
	cwd = filepath.Clean(cwd)
	best := ""
	for _, root := range roots {
		root = filepath.Clean(root)
		if cwd == root || strings.HasPrefix(cwd, root+string(filepath.Separator)) {
			if len(root) > len(best) {
				best = root
			}
		}
	}
	return best
}

// LoadConfig reads <root>/.pshield/config.yaml (or config.yml) and the files
// it includes, with strict schema enforcement, and returns them merged.
// A missing root file returns an empty Config (no overrides) and nil error.
// Unknown keys, invalid YAML, out-of-range ports, field conflicts (same field
// in both append and overwrite, within a file or across files), and a missing
// included file return an error.
//
// The .pshield directory and every config file must be plain entries: a
// symlink, or a file with a second hard link, would let the file be rewritten
// through a path the run-time ro-bind of .pshield does not cover, so either
// is an error.
func LoadConfig(root string) (*Config, error) {
	return load(root, nil)
}

// load is LoadConfig with candidate contents for some files (keyed by path),
// used in place of what is on disk: the editors validate an edit this way
// before writing it.
func load(root string, candidate map[string][]byte) (*Config, error) {
	dir := filepath.Join(root, ConfigDir)
	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("workspace config dir %s is a symlink; it must be a plain directory so pshield can keep it read-only", dir)
	}
	p, err := RootConfigPath(root)
	if err != nil {
		return nil, err
	}
	data, ok, err := readConfigFile(p, candidate)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &Config{path: p}, nil
	}
	cfg, err := parseConfig(p, data)
	if err != nil {
		return nil, err
	}
	if err := checkIncludeNames(p, cfg.Include); err != nil {
		return nil, err
	}
	if len(cfg.Include) == 0 {
		if err := cfg.checkActionGrants(); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	files := []*Config{cfg}
	for _, name := range cfg.Include {
		fp := filepath.Join(dir, name)
		data, ok, err := readConfigFile(fp, candidate)
		if err != nil {
			return nil, err
		}
		// Fail closed: a missing file's overwrite: may be what narrows access.
		if !ok {
			return nil, fmt.Errorf("%s: included file %s does not exist", p, fp)
		}
		f, err := parseConfig(fp, data)
		if err != nil {
			return nil, err
		}
		if f.Include != nil {
			return nil, fmt.Errorf("%s: include: is only allowed in %s", fp, filepath.Base(p))
		}
		files = append(files, f)
	}
	merged, err := mergeFiles(files)
	if err != nil {
		return nil, err
	}
	if err := merged.checkActionGrants(); err != nil {
		return nil, err
	}
	return merged, nil
}

// RootConfigPath returns the path of the workspace's root config file:
// <root>/.pshield/config.yaml, or config.yml if only that exists. It is an
// error for both to exist. With neither, it returns the config.yaml path.
func RootConfigPath(root string) (string, error) {
	var found []string
	for _, name := range rootConfigNames {
		p := filepath.Join(root, ConfigDir, name)
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			found = append(found, p)
		}
	}
	switch len(found) {
	case 0:
		return filepath.Join(root, ConfigPath), nil
	case 1:
		return found[0], nil
	}
	return "", fmt.Errorf("both %s and %s exist; keep one", found[0], found[1])
}

// HasConfig reports whether dir/.pshield holds a root config file.
func HasConfig(dir string) bool {
	for _, name := range rootConfigNames {
		if _, err := os.Lstat(filepath.Join(dir, ConfigDir, name)); err == nil {
			return true
		}
	}
	return false
}

// readConfigFile checks that p is a plain file (checkPlainFile) and returns
// its contents, or candidate[p] if set. ok is false if there is no such file.
func readConfigFile(p string, candidate map[string][]byte) (data []byte, ok bool, err error) {
	if err := checkPlainFile(p); err != nil {
		return nil, false, err
	}
	if data, ok := candidate[p]; ok {
		return data, true, nil
	}
	data, err = os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("load workspace config %s: %w", p, err)
	}
	return data, true, nil
}

// checkPlainFile rejects a symlinked config file and one with more than one
// hard link. A missing file is fine.
func checkPlainFile(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("workspace config %s is a symlink; it must be a plain file so pshield can keep it read-only", p)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return fmt.Errorf("workspace config %s has %d hard links; it must have exactly one so pshield can keep it read-only", p, st.Nlink)
	}
	return nil
}

// checkIncludeNames validates the root file's include: list. Each entry must
// be a .yaml/.yml file name directly in .pshield (the directory the run-time
// ro-bind covers), other than a root config file name, listed once.
func checkIncludeNames(p string, names []string) error {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		ext := filepath.Ext(name)
		switch {
		case name == "" || strings.ContainsAny(name, `/\`):
			return fmt.Errorf("%s: include: %q must be a file name in %s, without a directory", p, name, filepath.Dir(p))
		case ext != ".yaml" && ext != ".yml":
			return fmt.Errorf("%s: include: %q must end in .yaml or .yml", p, name)
		case name == rootConfigNames[0] || name == rootConfigNames[1]:
			return fmt.Errorf("%s: include: %q is a root config file name", p, name)
		case seen[name]:
			return fmt.Errorf("%s: include: %q is listed twice", p, name)
		}
		seen[name] = true
	}
	return nil
}

// parseConfig decodes and validates workspace config bytes; p is used only in
// error messages. Shared by LoadConfig and the editing helpers (which validate
// a candidate document before writing it).
func parseConfig(p string, data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return &Config{path: p}, nil
		}
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	cfg.path = p

	if err := validatePair(p, "", &cfg.Append, &cfg.Overwrite); err != nil {
		return nil, err
	}
	if err := validateActions(p, cfg.Actions); err != nil {
		return nil, err
	}
	for i := range cfg.Commands {
		r := &cfg.Commands[i]
		prefix := fmt.Sprintf("commands[%d].", i)
		if len(r.Match) == 0 {
			return nil, fmt.Errorf("%s: %smatch is required", p, prefix)
		}
		for _, pattern := range r.Match {
			if _, err := compileCommandPattern(pattern); err != nil {
				return nil, fmt.Errorf("%s: %smatch: %w", p, prefix, err)
			}
		}
		if err := validatePair(p, prefix, &r.Append, &r.Overwrite); err != nil {
			return nil, err
		}
		if err := validateHooks(p, prefix, r.Hooks); err != nil {
			return nil, err
		}
		r.file = p
	}
	return &cfg, nil
}

// validatePair validates one append/overwrite pair: the top-level one (prefix
// "") or a command rule's (prefix "commands[N].").
func validatePair(p, prefix string, appendSec, overwriteSec *Section) error {
	if err := validateSection(p, prefix+"append", appendSec); err != nil {
		return err
	}
	if err := validateSection(p, prefix+"overwrite", overwriteSec); err != nil {
		return err
	}
	if appendSec.Network.KeepProxyEnvOnShareNet != nil {
		return fmt.Errorf("%s: %sappend.network.keep_proxy_env_on_share_net is not supported (only valid in overwrite:)", p, prefix)
	}
	where := p
	if prefix != "" {
		where = p + ": " + strings.TrimSuffix(prefix, ".")
	}
	return checkConflicts(where, &Config{Append: *appendSec, Overwrite: *overwriteSec})
}

// validateSection checks network rules, port ranges, share namespaces, and
// content mounts for a single section.
func validateSection(path, name string, s *Section) error {
	for _, tool := range s.ProxyTools {
		if tool == "" || strings.ContainsAny(tool, "/\\.") {
			return fmt.Errorf("%s: %s.proxy_tools: %q is not a valid proxy tool name", path, name, tool)
		}
	}
	for i, entry := range s.Network.Allow {
		if _, err := policy.ParseNetRule(entry); err != nil {
			return fmt.Errorf("%s: %s.network.allow[%d]: %w", path, name, i, err)
		}
	}
	if err := policy.CheckMountKinds(policy.FilesystemConfig{RW: s.Filesystem.RW, RO: s.Filesystem.RO, DevBind: s.Filesystem.DevBind}); err != nil {
		return fmt.Errorf("%s: %s.%w", path, name, err)
	}
	for _, port := range s.ForwardSandboxToHost {
		if port < 1024 || port > 65535 {
			return fmt.Errorf("%s: %s.forward_sandbox_to_host: %d is out of range (1024-65535)", path, name, port)
		}
	}
	for _, port := range s.ForwardHostToSandbox {
		if port < 1024 || port > 65535 {
			return fmt.Errorf("%s: %s.forward_host_to_sandbox: %d is out of range (1024-65535)", path, name, port)
		}
	}
	validNamespaces := map[string]bool{"pid": true, "uts": true, "ipc": true, "net": true}
	for _, ns := range s.Share {
		if !validNamespaces[ns] {
			return fmt.Errorf("%s: %s.share: unknown namespace %q (valid: pid, uts, ipc, net)", path, name, ns)
		}
	}
	if err := rejectWildcardAllow(path, name, s.Environment.Allow); err != nil {
		return err
	}
	for key, v := range s.Environment.Overwrite {
		if err := policy.CheckOverwriteKey(key); err != nil {
			return fmt.Errorf("%s: %s.environment.overwrite: %w", path, name, err)
		}
		if err := policy.ValidateOverwriteTemplate(v); err != nil {
			return fmt.Errorf("%s: %s.environment.overwrite.%s: template %q: %w", path, name, key, v, err)
		}
	}
	return nil
}

// rejectWildcardAllow returns an error if any entry is a bare "*", which would
// pass every host variable (including secrets) into the sandbox. Scoped globs
// (APP_*) and literal names are permitted. Applied to inline workspace allow
// lists at load time; env_file-derived allow entries are checked the same way
// when the files are read.
func rejectWildcardAllow(path, name string, allow []string) error {
	for _, a := range allow {
		if strings.TrimSpace(a) == "*" {
			return fmt.Errorf("%s: %s.environment.allow: %q matches every host variable and is not permitted from a workspace (use specific names or scoped globs like APP_*)", path, name, a)
		}
	}
	return nil
}

// sectionFields are the Section fields that are present or absent as a
// whole, named as in the file. Presence is nil-ness: an explicit empty list
// is present (under overwrite: it clears the profile's list).
var sectionFields = []struct {
	name string
	set  func(*Section) bool
}{
	{"network.allow", func(s *Section) bool { return s.Network.Allow != nil }},
	{"forward_sandbox_to_host", func(s *Section) bool { return s.ForwardSandboxToHost != nil }},
	{"forward_host_to_sandbox", func(s *Section) bool { return s.ForwardHostToSandbox != nil }},
	{"share", func(s *Section) bool { return s.Share != nil }},
	{"proxy_tools", func(s *Section) bool { return s.ProxyTools != nil }},
	{"dbus", func(s *Section) bool { return s.DBus != nil }},
	{"actions", func(s *Section) bool { return s.Actions != nil }},
	{"filesystem.rw", func(s *Section) bool { return s.Filesystem.RW != nil }},
	{"filesystem.ro", func(s *Section) bool { return s.Filesystem.RO != nil }},
	{"filesystem.dev_bind", func(s *Section) bool { return s.Filesystem.DevBind != nil }},
	{"environment.allow", func(s *Section) bool { return s.Environment.Allow != nil }},
	{"environment.overwrite", func(s *Section) bool { return s.Environment.Overwrite != nil }},
	{"environment.env_file", func(s *Section) bool { return s.Environment.EnvFile != nil }},
	// Overwrite-only (validatePair rejects it under append:), so it can only
	// conflict across files.
	{"network.keep_proxy_env_on_share_net", func(s *Section) bool { return s.Network.KeepProxyEnvOnShareNet != nil }},
}

// checkConflicts rejects configs where the same field is present (even as an
// explicit empty list) in both append and overwrite. Ambiguity would force an arbitrary precedence rule;
// explicit failure is clearer.
func checkConflicts(path string, c *Config) error {
	for _, f := range sectionFields {
		if f.set(&c.Append) && f.set(&c.Overwrite) {
			return fmt.Errorf("%s: %s appears in both append and overwrite; pick one", path, f.name)
		}
	}
	return nil
}

// CheckFilesystemMounts rejects any per-project filesystem entry (rw, ro, or
// dev_bind, in any section including command rules) that targets the workspace's own .pshield
// directory or a path inside it. Honoring such a mount would let a project
// config re-expose <root>/.pshield as writable and tamper with the very file
// that governs the run. (BuildBwrapArgs already prevents this: protectMount
// pins every protected directory, <root>/.pshield included, read-only after
// each writable mount. This check turns a silently-ineffective config into a
// clear load-time error.)
//
// {project_root} is substituted first (so the editor's pre-write validation,
// which sees the file as written, catches "{project_root}/.pshield" too), then
// expand applies the same $VAR/~ expansion used at mount time (the launcher
// passes sandbox.ExpandPath); paths are compared after filepath.Clean. Glob
// metacharacters are not expanded here: protectMount, which checks the real
// mounted paths, is the actual protection, so a literal comparison is
// sufficient for the diagnostic.
//
// Errors name the file holding the entry.
func (c *Config) CheckFilesystemMounts(root string, expand func(string) string) error {
	for _, f := range c.Files() {
		if err := f.checkFilesystemMounts(root, expand); err != nil {
			if f.path == "" {
				return err
			}
			return fmt.Errorf("%s: %w", f.path, err)
		}
	}
	return nil
}

func (c *Config) checkFilesystemMounts(root string, expand func(string) string) error {
	pshieldDir := filepath.Clean(filepath.Join(root, ConfigDir))
	check := func(section, field string, entries []policy.Mount) error {
		for _, m := range entries {
			// The guard is about what appears at <root>/.pshield inside the
			// sandbox, so compare the destination (sandbox) side.
			p := expand(ExpandProjectRoot(m.Sandbox, root))
			if p == "" {
				continue
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(root, p)
			}
			p = filepath.Clean(p)
			if p == pshieldDir || strings.HasPrefix(p, pshieldDir+string(filepath.Separator)) {
				return fmt.Errorf("%s.filesystem.%s: %q targets the workspace's own %s directory, which is read-only by design and cannot be remounted", section, field, m.Sandbox, ConfigDir)
			}
		}
		return nil
	}
	for _, ns := range c.sections() {
		fs := ns.s.Filesystem
		if err := check(ns.name, "rw", fs.RW); err != nil {
			return err
		}
		if err := check(ns.name, "ro", fs.RO); err != nil {
			return err
		}
		if err := check(ns.name, "dev_bind", fs.DevBind); err != nil {
			return err
		}
	}
	return nil
}

// Apply modifies cfg in place:
//   - overwrite.X, if present, replaces cfg.X entirely — an explicit empty
//     list (`share: []`, `proxy_tools: []`, `network: {allow: []}`) clears it;
//   - otherwise append.X (if non-empty) is unioned into cfg.X (deduplicated).
//
// Absent fields leave cfg untouched. YAML decodes an explicit [] as an empty
// non-nil slice and an absent (or valueless) key as nil, which is what tells
// "clear" from "not set" apart. Conflicts (both sections set for the
// same field) are rejected at load time so Apply never sees that case. Command
// rules are not applied here: the launcher selects one with MatchRule and
// applies it as a second layer.
func (c *Config) Apply(cfg *policy.Config) {
	switch {
	case c.Overwrite.Network.Allow != nil:
		cfg.Network.Allow = c.Overwrite.Network.Allow
	case len(c.Append.Network.Allow) > 0:
		cfg.Network.Allow = appendUniqueString(cfg.Network.Allow, c.Append.Network.Allow...)
	}
	if c.Overwrite.Network.KeepProxyEnvOnShareNet != nil {
		cfg.Network.KeepProxyEnvOnShareNet = *c.Overwrite.Network.KeepProxyEnvOnShareNet
	}
	switch {
	case c.Overwrite.Filesystem.RW != nil:
		cfg.Filesystem.RW = c.Overwrite.Filesystem.RW
	case len(c.Append.Filesystem.RW) > 0:
		cfg.Filesystem.RW = appendUniqueMount(cfg.Filesystem.RW, c.Append.Filesystem.RW...)
	}
	switch {
	case c.Overwrite.Filesystem.RO != nil:
		cfg.Filesystem.RO = c.Overwrite.Filesystem.RO
	case len(c.Append.Filesystem.RO) > 0:
		cfg.Filesystem.RO = appendUniqueMount(cfg.Filesystem.RO, c.Append.Filesystem.RO...)
	}
	switch {
	case c.Overwrite.Filesystem.DevBind != nil:
		cfg.Filesystem.DevBind = c.Overwrite.Filesystem.DevBind
	case len(c.Append.Filesystem.DevBind) > 0:
		cfg.Filesystem.DevBind = appendUniqueMount(cfg.Filesystem.DevBind, c.Append.Filesystem.DevBind...)
	}
	switch {
	case c.Overwrite.ForwardSandboxToHost != nil:
		cfg.ForwardSandboxToHost = c.Overwrite.ForwardSandboxToHost
	case len(c.Append.ForwardSandboxToHost) > 0:
		cfg.ForwardSandboxToHost = appendUniqueInt(cfg.ForwardSandboxToHost, c.Append.ForwardSandboxToHost...)
	}
	switch {
	case c.Overwrite.ForwardHostToSandbox != nil:
		cfg.ForwardHostToSandbox = c.Overwrite.ForwardHostToSandbox
	case len(c.Append.ForwardHostToSandbox) > 0:
		cfg.ForwardHostToSandbox = appendUniqueInt(cfg.ForwardHostToSandbox, c.Append.ForwardHostToSandbox...)
	}
	switch {
	case c.Overwrite.Share != nil:
		cfg.Share = c.Overwrite.Share
	case len(c.Append.Share) > 0:
		cfg.Share = appendUniqueString(cfg.Share, c.Append.Share...)
	}
	switch {
	case c.Overwrite.ProxyTools != nil:
		cfg.ProxyTools = c.Overwrite.ProxyTools
	case len(c.Append.ProxyTools) > 0:
		cfg.ProxyTools = appendUniqueString(cfg.ProxyTools, c.Append.ProxyTools...)
	}
	// Merged into a copy, so a later layer's append never writes through to
	// this config's own section.
	switch {
	case c.Overwrite.DBus != nil:
		cfg.DBus = policy.MergeDBus(nil, c.Overwrite.DBus)
	case c.Append.DBus != nil:
		cfg.DBus = policy.MergeDBus(cfg.DBus, c.Append.DBus)
	}
}

// CheckDuplicate returns an error if newRoot is already registered. Nesting
// (newRoot an ancestor or descendant of an existing root) is allowed: FindRoot
// picks the closest root at or above cwd, and the launcher protects every registered
// root's .pshield directory in every sandbox.
func CheckDuplicate(newRoot string, existing []string) error {
	newRoot = filepath.Clean(newRoot)
	for _, raw := range existing {
		if newRoot == filepath.Clean(raw) {
			return fmt.Errorf("workspace %q is already registered", newRoot)
		}
	}
	return nil
}

// EnsureDir creates <root>/.pshield/ and an empty config.yaml inside it if
// they do not exist (a config.yml counts as the config file). It is safe to
// call when the directory already exists.
// The directory is created with mode 0755, the file with mode 0644. Called
// at run time (as the invoking user) so ownership is correct; workspace
// registration itself never touches the project tree.
func EnsureDir(root string) error {
	dir := filepath.Join(root, ConfigDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if HasConfig(root) {
		return nil
	}
	cfgPath := filepath.Join(root, ConfigPath)
	if _, err := os.Lstat(cfgPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat %s: %w", cfgPath, err)
	}
	f, err := os.OpenFile(cfgPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return fmt.Errorf("create %s: %w", cfgPath, err)
	}
	return f.Close()
}

// appendUniqueMount appends mount items to base, skipping entries already
// present (matched on both host and sandbox path).
func appendUniqueMount(base []policy.Mount, items ...policy.Mount) []policy.Mount {
	seen := make(map[policy.Mount]bool, len(base))
	for _, m := range base {
		seen[m] = true
	}
	for _, m := range items {
		if !seen[m] {
			base = append(base, m)
			seen[m] = true
		}
	}
	return base
}

// appendUniqueString appends items to base, skipping values already present.
func appendUniqueString(base []string, items ...string) []string {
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

// appendUniqueInt appends items to base, skipping values already present.
func appendUniqueInt(base []int, items ...int) []int {
	seen := make(map[int]bool, len(base))
	for _, v := range base {
		seen[v] = true
	}
	for _, v := range items {
		if !seen[v] {
			base = append(base, v)
			seen[v] = true
		}
	}
	return base
}
