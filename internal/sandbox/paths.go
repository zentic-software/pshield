// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zentic-software/pshield/internal/policy"
)

// ExpandPath replaces $VAR and ${VAR} references and leading ~/ in a path.
func ExpandPath(p string) string {
	p = os.ExpandEnv(p)
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		p = filepath.Join(home, p[2:])
	}
	return p
}

// expandMountPath applies $VAR/~ expansion and then lexical cleaning
// (filepath.Clean) to one mount path, so "/a/b/../c" and "/a/c/" both become
// "/a/c". Cleaning here, in the one place every mount path flows through, is
// what lets CheckMountDeny inspect exactly the path BuildBwrapArgs mounts. An
// empty result (an unset $VAR) stays empty so callers can skip it.
func expandMountPath(p string) string {
	p = ExpandPath(p)
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}

// expandAppendPath expands one site-wide ro_append/rw_append entry (always
// same-path) into the concrete host paths it mounts: expandMountPath, then
// glob expansion. Returns nil for an unset $VAR or a glob matching nothing.
func expandAppendPath(raw string) ([]string, error) {
	expanded := expandMountPath(raw)
	if expanded == "" {
		return nil, nil
	}
	return ResolveGlob(expanded)
}

// expandMountPairs expands a policy.Mount into (host source, sandbox
// destination) pairs ready for bwrap. For the same-path form (host == sandbox)
// it applies $VAR/~ expansion plus glob expansion, with the destination equal
// to each matched source. For a genuine remap (host != sandbox) globbing is
// not applied — a remap maps one explicit source to one explicit destination,
// and fanning a glob out to a single destination would be ambiguous. A mount
// whose host expands to "" (unset $VAR) yields no pairs and is skipped
// silently.
func expandMountPairs(m policy.Mount) ([][2]string, error) {
	host := expandMountPath(m.Host)
	if host == "" {
		return nil, nil
	}
	if !m.IsRemap() {
		paths, err := ResolveGlob(host)
		if err != nil {
			return nil, err
		}
		pairs := make([][2]string, 0, len(paths))
		for _, p := range paths {
			pairs = append(pairs, [2]string{p, p})
		}
		return pairs, nil
	}
	sandbox := expandMountPath(m.Sandbox)
	if sandbox == "" {
		return nil, nil
	}
	return [][2]string{{host, sandbox}}, nil
}

// ResolveGlob returns matching paths for a glob pattern, or the original path
// in a slice if the pattern contains no wildcards or matches nothing.
func ResolveGlob(pattern string) ([]string, error) {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}, nil
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		// Pattern matched nothing; skip silently (directory may not exist yet)
		return nil, nil
	}
	return matches, nil
}

// ExpandedRWPaths returns the read-write mount paths as they appear inside the
// sandbox (the destination side), after expanding environment variables and
// glob patterns. Used by debug mode to classify filesystem writes reported by
// the trace library, which observes sandbox paths.
func ExpandedRWPaths(cfg *policy.Config) ([]string, error) {
	return expandedDestPaths(cfg.Filesystem.RW, "rw")
}

// ExpandedROPaths returns the read-only mount paths as they appear inside the
// sandbox (the destination side), after expanding environment variables and
// glob patterns. Used by debug mode to classify filesystem reads reported by
// the trace library.
func ExpandedROPaths(cfg *policy.Config) ([]string, error) {
	return expandedDestPaths(cfg.Filesystem.RO, "ro")
}

// expandedDestPaths collects the sandbox-side (destination) paths of a mount
// list after $VAR/~/glob expansion.
func expandedDestPaths(mounts []policy.Mount, label string) ([]string, error) {
	var result []string
	for _, m := range mounts {
		pairs, err := expandMountPairs(m)
		if err != nil {
			return nil, fmt.Errorf("expand %s path %q: %w", label, m.Host, err)
		}
		for _, pr := range pairs {
			result = append(result, pr[1])
		}
	}
	return result, nil
}

// ExpandedROAppendPaths returns the read-only append paths from opts after
// expanding environment variables and glob patterns. Mirrors ExpandedROPaths
// for the site-wide append list. Used by debug mode.
func ExpandedROAppendPaths(opts Options) ([]string, error) {
	var result []string
	for _, rawPath := range opts.ROAppend {
		paths, err := expandAppendPath(rawPath)
		if err != nil {
			return nil, fmt.Errorf("expand ro_append path %q: %w", rawPath, err)
		}
		result = append(result, paths...)
	}
	return result, nil
}

// CheckMountDeny returns an error if any mount — per-policy rw/ro/dev_bind
// (including workspace-supplied entries, already merged into cfg) or the
// site-wide ro_append/rw_append lists — would bind a host path matching an
// expanded pwd.deny pattern, so a denied directory is never exposed even when
// the current directory check passes.
//
// The check runs on the host (source) paths BuildBwrapArgs will actually
// mount, never on the raw config strings:
//   - $VAR/~ expanded and lexically cleaned (expandMountPath), so ".."
//     segments cannot dodge an exact-match deny ("/home/u/p/../.." is
//     "/home/u");
//   - glob-expanded, so a wildcard mount ("/home/*") is checked per match
//     rather than as a literal pattern string;
//   - made absolute against the working directory (bwrap resolves a relative
//     source against its cwd, which is ours); and
//   - checked both as written and with symlinks resolved (ResolveSymlinks),
//     so a symlink pointing at a denied directory is caught too. A path that
//     does not exist yet (an rw mount about to be created) is resolved
//     through its deepest existing ancestor.
//
// A remap is checked on its host side: deny bounds which host paths may be
// exposed, so a remap must not smuggle a denied directory in under a
// different sandbox destination.
func CheckMountDeny(cfg *policy.Config, opts Options, denyPaths []string) error {
	patterns := make([]string, 0, len(denyPaths))
	for _, d := range denyPaths {
		if p := expandMountPath(d); p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return nil
	}

	sources, err := mountSources(cfg, opts)
	if err != nil {
		return err
	}
	for _, src := range sources {
		abs, err := filepath.Abs(src)
		if err != nil {
			return fmt.Errorf("resolve mount path %q: %w", src, err)
		}
		candidates := []string{abs}
		if real := ResolveSymlinks(abs); real != abs {
			candidates = append(candidates, real)
		}
		for _, c := range candidates {
			for _, pattern := range patterns {
				if matched, _ := policy.MatchDenyGlob(pattern, c); matched {
					shown := fmt.Sprintf("%q", src)
					if c != src {
						shown = fmt.Sprintf("%q (resolves to %q)", src, c)
					}
					return fmt.Errorf(
						"mount path %s matches pwd.deny pattern %q; "+
							"remove it from the policy or the deny list",
						shown, pattern,
					)
				}
			}
		}
	}
	return nil
}

// mountSources returns the host (source) path of every mount BuildBwrapArgs
// will render from the policy and the site-wide append lists: per-policy
// rw/ro/dev_bind (workspace entries included, already merged into cfg), then
// rw_append/ro_append, each $VAR/~ expanded, cleaned, and glob-expanded.
func mountSources(cfg *policy.Config, opts Options) ([]string, error) {
	var sources []string
	for _, list := range [][]policy.Mount{cfg.Filesystem.RW, cfg.Filesystem.RO, cfg.Filesystem.DevBind} {
		for _, m := range list {
			pairs, err := expandMountPairs(m)
			if err != nil {
				return nil, fmt.Errorf("expand mount path %q: %w", m.Host, err)
			}
			for _, pr := range pairs {
				sources = append(sources, pr[0])
			}
		}
	}
	for _, list := range [][]string{opts.RWAppend, opts.ROAppend} {
		for _, raw := range list {
			paths, err := expandAppendPath(raw)
			if err != nil {
				return nil, fmt.Errorf("expand append path %q: %w", raw, err)
			}
			sources = append(sources, paths...)
		}
	}
	return sources, nil
}

// CheckMountRuntimeDir returns an error if any mount (the same set
// CheckMountDeny inspects) would expose pshieldDir, pshield's own runtime
// directory ($XDG_RUNTIME_DIR/pshield): a mount of the directory itself, of
// anything inside it, or of any ancestor that contains it ($XDG_RUNTIME_DIR,
// /run/user, /run, /).
//
// Read-only is refused too. tokens/ holds the token of every running sandbox,
// and the tool already reaches proxy.sock, so reading another tool's token is
// enough to borrow that tool's network allowlist. Writable access would also
// let it mint tokens and write .network allowlist and port-forward
// registration files. opts.Protected is not the fix: it leaves the protected
// directory readable.
//
// pshield's own binds (proxy.sock, the forwarding socket dirs) are rendered
// from Options and never pass through here. Paths are compared as written and
// symlink-resolved, on both sides.
func CheckMountRuntimeDir(cfg *policy.Config, opts Options, pshieldDir string) error {
	protected := []string{filepath.Clean(pshieldDir)}
	if real := ResolveSymlinks(protected[0]); real != protected[0] {
		protected = append(protected, real)
	}
	sources, err := mountSources(cfg, opts)
	if err != nil {
		return err
	}
	for _, src := range sources {
		abs, err := filepath.Abs(src)
		if err != nil {
			return fmt.Errorf("resolve mount path %q: %w", src, err)
		}
		candidates := []string{abs}
		if real := ResolveSymlinks(abs); real != abs {
			candidates = append(candidates, real)
		}
		for _, c := range candidates {
			for _, dir := range protected {
				if pathWithin(c, dir) || pathWithin(dir, c) {
					shown := fmt.Sprintf("%q", src)
					if c != src {
						shown = fmt.Sprintf("%q (resolves to %q)", src, c)
					}
					return fmt.Errorf(
						"mount path %s would expose pshield's runtime directory %q "+
							"(sandbox tokens and registration files); mount a narrower path",
						shown, dir,
					)
				}
			}
		}
	}
	return nil
}

// ResolveSymlinks returns p with every symlink resolved. When p does not
// exist (yet), the deepest existing ancestor is resolved and the remaining
// components are re-appended, mirroring where MkdirAll + bind would land.
// Falls back to p itself when nothing along the path can be resolved.
func ResolveSymlinks(p string) string {
	rest := ""
	for cur := p; ; {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// UsesCWD reports whether any rw or ro path in cfg references $PWD.
// When true, the current working directory must be validated against config.yaml
// before launching the sandbox.
func UsesCWD(cfg *policy.Config) bool {
	for _, list := range [][]policy.Mount{cfg.Filesystem.RW, cfg.Filesystem.RO} {
		for _, m := range list {
			if referencesPWD(m.Host) || referencesPWD(m.Sandbox) {
				return true
			}
		}
	}
	return false
}

func referencesPWD(p string) bool {
	return strings.Contains(p, "$PWD") || strings.Contains(p, "${PWD}")
}
