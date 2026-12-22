// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mount is a single filesystem bind-mount entry in a tool's filesystem.rw,
// filesystem.ro, or filesystem.dev_bind list (and the same fields of a
// workspace's per-project overrides).
//
// In YAML it may be written either as a scalar path — in which case the host
// source and in-sandbox destination are identical — or as a mapping with
// distinct host (source) and sandbox (destination) paths:
//
//	ro:
//	  - "$HOME/.gitconfig"                 # host == sandbox
//	  - host: "$HOME/.config/agent-gh"     # real file on the host
//	    sandbox: "$HOME/.config/gh"        # path the tool sees in the sandbox
//
// Both fields undergo the same $VAR/~ expansion as the scalar form, and a
// mapping whose host equals its sandbox path is globbed like it. The remap form is unprivileged: it
// is a plain bwrap bind with a different destination, so the mounted files keep
// their host ownership and the sandbox process (same uid) accesses them exactly
// as it would on the host.
//
// A third form, only valid under filesystem.ro, places generated text at a
// sandbox path instead of binding a host path:
//
//	ro:
//	  - sandbox: /etc/ssh/ssh_config
//	    mode: prepend                      # replace | prepend | append (required)
//	    content: |
//	      Host * !localhost !127.0.0.1
//	          ProxyCommand {{ connect }} %h %p
//	      Match all
//
// content is a text/template (see ContentFuncs). With prepend/append it is
// combined with the host's file at host: (default: the sandbox path); replace
// uses the content alone and takes no host:. The launcher renders the result
// into a private file and ro-binds it, so the host file is never modified.
// With if_exists: true a prepend/append entry is skipped, silently, when its
// host file does not exist.
type Mount struct {
	Host    string // source path on the host (pre-expansion); for content mounts, the file combined by prepend/append
	Sandbox string // destination path inside the sandbox (pre-expansion)
	// IsContent marks the generated-content form; Content and Mode are only
	// meaningful when it is set.
	IsContent bool
	Content   string
	Mode      string // ContentReplace, ContentPrepend, or ContentAppend
	// IfExists skips a prepend/append content mount without a note when its
	// host file is missing, where a missing one otherwise counts as empty.
	IfExists bool
	// File marks an rw path as a file: a missing one is created (0600) with
	// Initial as its content, where any other missing rw path becomes a
	// directory.
	File    bool
	Initial string

	// ProjectBase and ProjectRel are set by ResolveProjectPaths (and a
	// workspace's ResolveProjectRoot) for a path that started with a project
	// token: the absolute directory the token resolved to, and the clean
	// relative rest below it. The sandbox can write the project, so the
	// launcher opens such a path from ProjectBase without following symlinks
	// (sandbox.OpenProjectPath) and binds what it opened, never a path a
	// planted link could redirect.
	ProjectBase string
	ProjectRel  string
	// FD, when non-zero, is the descriptor bwrap binds this mount from
	// (--bind-fd/--ro-bind-fd) instead of Host.
	FD int
}

// MaxInitial caps a file: mount's initial content, like a content mount's.
const MaxInitial = 64 << 10

// Content mount modes. There is no default: a content mount must name one.
const (
	ContentReplace = "replace"
	ContentPrepend = "prepend"
	ContentAppend  = "append"
)

// ProjectRootToken is replaced with the absolute root of the registered
// workspace the tool runs in. In a workspace's .pshield/config.yaml it is
// always set (filesystem mounts, environment.overwrite values, env_file). In a
// tool profile there may be none: a mount using it is then skipped, and a
// variable using it left unset, each with a note.
const ProjectRootToken = "{project_root}"

// ProjectRootOrPWDToken is ProjectRootToken, falling back to the working
// directory outside a registered workspace. Written with $PWD inside the
// braces so a reader sees the fallback; it is never $VAR-expanded.
const ProjectRootOrPWDToken = "{project_root|$PWD}"

// projectTokens lists the tokens, longest first, so a prefix match picks the
// right one.
var projectTokens = []string{ProjectRootOrPWDToken, ProjectRootToken}

// HasProjectToken reports whether s contains either project token.
func HasProjectToken(s string) bool {
	return strings.Contains(s, ProjectRootToken) || strings.Contains(s, ProjectRootOrPWDToken)
}

// splitProjectToken returns the token p starts with and the rest of p.
func splitProjectToken(p string) (token, rest string, ok bool) {
	for _, t := range projectTokens {
		if rest, ok := strings.CutPrefix(p, t); ok {
			return t, rest, true
		}
	}
	return "", "", false
}

// ProjectRel checks the part of a mount path after its project token and
// returns it relative and clean ("" for the token alone). It must be empty or
// start with "/", and may not leave the project ("..") or glob: the launcher
// opens it component by component from the project root.
func ProjectRel(rest string) (string, error) {
	if rest == "" {
		return "", nil
	}
	if !strings.HasPrefix(rest, "/") {
		return "", fmt.Errorf("the token must be followed by / or end the path")
	}
	// Before cleaning, which would turn "/../x" into "/x" silently.
	for _, part := range strings.Split(rest, "/") {
		if part == ".." {
			return "", fmt.Errorf("a project path cannot leave the project (..)")
		}
	}
	rel := strings.TrimPrefix(path.Clean(rest), "/")
	if strings.ContainsAny(rel, "*?[") {
		return "", fmt.Errorf("a project path cannot use a glob")
	}
	if rel == "." {
		rel = ""
	}
	return rel, nil
}

// checkNoProjectRoot rejects mounts that use a project token where there is
// no project: config.yaml and proxy tools. label names the list in the error.
func checkNoProjectRoot(label string, mounts []Mount) error {
	for _, m := range mounts {
		for _, p := range []string{m.Host, m.Sandbox} {
			if HasProjectToken(p) {
				return fmt.Errorf("%s: %q uses a project token, which is only valid in a tool profile or a registered workspace's .pshield/config.yaml", label, p)
			}
		}
	}
	return nil
}

// checkProfileProjectPaths validates project tokens in a tool profile's
// mounts: only at the start of a same-path rw or ro mount, never in
// dev_bind, a content mount, or a file: mount, and the rest as ProjectRel
// requires.
func checkProfileProjectPaths(fs FilesystemConfig) error {
	if err := checkNoProjectRoot("filesystem.dev_bind", fs.DevBind); err != nil {
		return err
	}
	for _, l := range []struct {
		label  string
		mounts []Mount
	}{{"filesystem.rw", fs.RW}, {"filesystem.ro", fs.RO}} {
		for _, m := range l.mounts {
			if !HasProjectToken(m.Host) && !HasProjectToken(m.Sandbox) {
				continue
			}
			_, rest, ok := splitProjectToken(m.Host)
			switch {
			case m.IsContent:
				return fmt.Errorf("%s: %q: a content mount cannot use a project token", l.label, m.Sandbox)
			case m.File:
				return fmt.Errorf("%s: %q: a file: mount cannot use a project token", l.label, m.Host)
			case m.IsRemap():
				return fmt.Errorf("%s: %q: a project path is mounted at the same path, so it takes no separate sandbox path", l.label, m.Host)
			case !ok || HasProjectToken(rest):
				return fmt.Errorf("%s: %q: a project token must start the path, once", l.label, m.Host)
			}
			if _, err := ProjectRel(rest); err != nil {
				return fmt.Errorf("%s: %q: %w", l.label, m.Host, err)
			}
		}
	}
	return nil
}

// ResolveProjectPaths replaces the project tokens in cfg's rw and ro mounts
// and environment.overwrite values. root is the registered workspace root, or
// "" outside one; pwd is the working directory. {project_root|$PWD} becomes
// root, else pwd; {project_root} becomes root, and outside a workspace the
// mount is dropped and the variable deleted, each with a note. A resolved
// mount is marked (ProjectBase, ProjectRel) for sandbox.OpenProjectPath. In a
// value the path goes in as a template literal, so nothing in it is read as
// template syntax. Run it after the workspace layers are applied and before
// anything expands or checks a path: $PWD inside the token must never reach
// os.ExpandEnv.
func ResolveProjectPaths(cfg *Config, root, pwd string) (notes []string) {
	base := func(token string) string {
		if token == ProjectRootOrPWDToken && root == "" {
			return pwd
		}
		return root
	}
	for _, l := range []struct {
		label string
		list  *[]Mount
	}{{"filesystem.rw", &cfg.Filesystem.RW}, {"filesystem.ro", &cfg.Filesystem.RO}} {
		kept := (*l.list)[:0]
		for _, m := range *l.list {
			token, rest, ok := splitProjectToken(m.Host)
			if !ok || m.IsContent {
				kept = append(kept, m)
				continue
			}
			b := base(token)
			rel, err := ProjectRel(rest)
			if b == "" || err != nil {
				notes = append(notes, fmt.Sprintf("%s: %s skipped: %s is only set in a registered workspace (%s falls back to the working directory)", l.label, m.Host, ProjectRootToken, ProjectRootOrPWDToken))
				continue
			}
			m.Host = filepath.Join(b, rel)
			m.Sandbox = m.Host
			m.ProjectBase, m.ProjectRel = b, rel
			kept = append(kept, m)
		}
		*l.list = kept
	}
	keys := make([]string, 0, len(cfg.Environment.Overwrite))
	for k := range cfg.Environment.Overwrite {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := cfg.Environment.Overwrite[k]
		if !HasProjectToken(v) {
			continue
		}
		if root == "" && strings.Contains(v, ProjectRootToken) {
			delete(cfg.Environment.Overwrite, k)
			notes = append(notes, fmt.Sprintf("%s not set: its value uses %s, which is only set in a registered workspace (%s falls back to the working directory)", k, ProjectRootToken, ProjectRootOrPWDToken))
			continue
		}
		cfg.Environment.Overwrite[k] = ReplaceProjectTokens(v, base(ProjectRootOrPWDToken), base(ProjectRootToken))
	}
	return notes
}

// ReplaceProjectTokens replaces both tokens in an environment.overwrite
// template with template literals of the given paths.
func ReplaceProjectTokens(v, orPWD, root string) string {
	v = strings.ReplaceAll(v, ProjectRootOrPWDToken, LiteralTemplate(orPWD))
	return strings.ReplaceAll(v, ProjectRootToken, LiteralTemplate(root))
}

// CheckMountKinds rejects a mount form in a list where it means nothing.
// Content mounts belong under filesystem.ro only: a generated file is
// read-only by construction, and binding one rw or as a device makes no
// sense. file: belongs under filesystem.rw only, the one list that creates
// a missing path.
func CheckMountKinds(fs FilesystemConfig) error {
	for _, l := range []struct {
		label  string
		mounts []Mount
	}{{"filesystem.rw", fs.RW}, {"filesystem.dev_bind", fs.DevBind}} {
		for _, m := range l.mounts {
			if m.IsContent {
				return fmt.Errorf("%s: %q: content: is only valid under filesystem.ro", l.label, m.Sandbox)
			}
		}
	}
	for _, l := range []struct {
		label  string
		mounts []Mount
	}{{"filesystem.ro", fs.RO}, {"filesystem.dev_bind", fs.DevBind}} {
		for _, m := range l.mounts {
			if m.File {
				return fmt.Errorf("%s: %q: file: is only valid under filesystem.rw, which creates a missing path", l.label, m.Host)
			}
		}
	}
	return nil
}

// IsRemap reports whether the mount uses distinct host and sandbox paths.
// The comparison is on the raw (pre-expansion) values, so two entries written
// with the same $VAR are treated as same-path.
func (m Mount) IsRemap() bool { return m.Host != m.Sandbox }

// UnmarshalYAML accepts either a scalar string (host == sandbox) or a mapping
// with explicit host/sandbox keys. host is required in the mapping form;
// sandbox defaults to host when omitted. Unknown keys are rejected so that a
// typo (or an attempt to smuggle an unsupported attribute) fails loudly rather
// than being silently ignored.
func (m *Mount) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		if err := node.Decode(&m.Host); err != nil {
			return err
		}
		m.Sandbox = m.Host
		return nil
	case yaml.MappingNode:
		const allowedKeys = "host, sandbox, file, initial, content, mode, if_exists"
		hasContent := false
		for i := 0; i+1 < len(node.Content); i += 2 {
			switch key := node.Content[i].Value; key {
			case "host", "sandbox", "mode", "file", "initial", "if_exists":
			case "content":
				hasContent = true
			default:
				return fmt.Errorf("filesystem mount: unknown key %q (allowed: %s)", key, allowedKeys)
			}
		}
		var raw struct {
			Host     string `yaml:"host"`
			Sandbox  string `yaml:"sandbox"`
			Content  string `yaml:"content"`
			Mode     string `yaml:"mode"`
			File     bool   `yaml:"file"`
			Initial  string `yaml:"initial"`
			IfExists bool   `yaml:"if_exists"`
		}
		if err := node.Decode(&raw); err != nil {
			return err
		}
		if hasContent && (raw.File || raw.Initial != "") {
			return fmt.Errorf("filesystem mount: %q: file: and initial: do not combine with content: (a content mount is always a file)", raw.Sandbox)
		}
		if hasContent {
			return m.setContent(raw.Host, raw.Sandbox, raw.Content, raw.Mode, raw.IfExists)
		}
		if raw.Mode != "" {
			return fmt.Errorf("filesystem mount: mode is only valid together with content")
		}
		if raw.IfExists {
			return fmt.Errorf("filesystem mount: if_exists is only valid together with content")
		}
		if raw.Host == "" {
			return fmt.Errorf("filesystem mount: host is required in a {host, sandbox} mapping")
		}
		if raw.Sandbox == "" {
			raw.Sandbox = raw.Host
		}
		if raw.File && strings.ContainsAny(raw.Host, "*?[") {
			return fmt.Errorf("filesystem mount: %q: file: names one path; globs are not allowed", raw.Host)
		}
		if raw.Initial != "" && !raw.File {
			return fmt.Errorf("filesystem mount: %q: initial: is only valid together with file: true", raw.Host)
		}
		if len(raw.Initial) > MaxInitial {
			return fmt.Errorf("filesystem mount: %q: initial: is over %d bytes", raw.Host, MaxInitial)
		}
		*m = Mount{Host: raw.Host, Sandbox: raw.Sandbox, File: raw.File, Initial: raw.Initial}
		return nil
	default:
		return fmt.Errorf("filesystem mount: expected a path string, a {host, sandbox, file} mapping, or a {sandbox, mode, content} mapping")
	}
}

func (m *Mount) setContent(host, sandbox, content, mode string, ifExists bool) error {
	if sandbox == "" {
		return fmt.Errorf("filesystem mount: sandbox is required with content")
	}
	if strings.ContainsAny(sandbox, "*?[") {
		return fmt.Errorf("filesystem mount: %q: a content mount names one file; globs are not allowed", sandbox)
	}
	switch mode {
	case ContentReplace:
		if host != "" {
			return fmt.Errorf("filesystem mount: %q: host is not used with mode: replace", sandbox)
		}
		if ifExists {
			return fmt.Errorf("filesystem mount: %q: if_exists is not used with mode: replace (it reads no host file)", sandbox)
		}
	case ContentPrepend, ContentAppend:
		if host == "" {
			host = sandbox
		}
	case "":
		return fmt.Errorf("filesystem mount: %q: content requires an explicit mode (replace, prepend, or append)", sandbox)
	default:
		return fmt.Errorf("filesystem mount: %q: mode %q is invalid (replace, prepend, or append)", sandbox, mode)
	}
	if err := ValidateContentTemplate(content); err != nil {
		return fmt.Errorf("filesystem mount: %q: %w", sandbox, err)
	}
	*m = Mount{Host: host, Sandbox: sandbox, IsContent: true, Content: content, Mode: mode, IfExists: ifExists}
	return nil
}

// Mounts builds a slice of same-path mounts from bare paths. It is a
// convenience for constructing FilesystemConfig values in code and tests.
func Mounts(paths ...string) []Mount {
	out := make([]Mount, len(paths))
	for i, p := range paths {
		out[i] = Mount{Host: p, Sandbox: p}
	}
	return out
}

// appendUniqueMounts appends items to base, skipping mounts already present.
// Two mounts are equal when both their host and sandbox paths match, so a
// remap and a same-path mount of the same host are distinct entries.
func appendUniqueMounts(base []Mount, items ...Mount) []Mount {
	seen := make(map[Mount]bool, len(base))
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
