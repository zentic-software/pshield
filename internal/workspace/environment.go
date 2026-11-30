// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zentic-software/pshield/internal/policy"
)

// ApplyEnvironment merges the workspace's environment overrides into cfg. It
// runs AFTER Config.Apply (so cfg.Filesystem is already final) because the
// gate that decides whether an env_file may be loaded is the resolved
// filesystem.rw/ro mount list — a file is honored only if it lives under a
// path the sandbox itself can see.
//
// Unlike Apply, this method performs I/O (reading dotenv files), so it lives
// apart from the pure Apply and takes an expand function and a warn callback.
// All env_file access problems (path outside the filesystem allowlist, missing
// file, symlink escaping the allowlist, malformed content) are non-fatal:
// the offending file (or line) is skipped with a warning. Inline "*" in
// environment.allow is already rejected at load time; an "*" appearing inside
// a dotenv file is skipped per-entry here so a tool-influenced file cannot
// hard-fail every run.
//
// Precedence:
//   - Within a section, the overwrite map is: env_files in array order (last
//     wins), then the inline overwrite map on top (inline beats file).
//   - The allow list is the union of the inline list and file-derived bare
//     keys.
//   - overwrite: section replaces cfg's list/map; append: section unions the
//     allow list and merges the overwrite map with the PROJECT winning on
//     conflict (this deliberately differs from include:, where the base wins).
func (c *Config) ApplyEnvironment(cfg *policy.Config, root string, expand func(string) string, warnf func(string, ...interface{})) {
	roots := expandHostRoots([][]policy.Mount{cfg.Filesystem.RW, cfg.Filesystem.RO}, expand)

	appendAllow, appendOverwrite := resolveSectionEnv("append", &c.Append.Environment, root, roots, expand, warnf)
	overwriteAllow, overwriteOverwrite := resolveSectionEnv("overwrite", &c.Overwrite.Environment, root, roots, expand, warnf)

	// An overwrite: target is set when it is written inline (an explicit
	// `allow: []` / `overwrite: {}` clears the profile's) or when its
	// env_files contribute entries to it.
	switch {
	case c.Overwrite.Environment.Allow != nil || len(overwriteAllow) > 0:
		cfg.Environment.Allow = overwriteAllow
	case len(appendAllow) > 0:
		cfg.Environment.Allow = appendUniqueString(cfg.Environment.Allow, appendAllow...)
	}

	switch {
	case c.Overwrite.Environment.Overwrite != nil || len(overwriteOverwrite) > 0:
		cfg.Environment.Overwrite = overwriteOverwrite
	case len(appendOverwrite) > 0:
		cfg.Environment.Overwrite = mergeMapProjectWins(cfg.Environment.Overwrite, appendOverwrite)
	}
}

// resolveSectionEnv combines one section's inline allow/overwrite with the
// contents of its env_file list into a single (allow, overwrite) pair, applying
// the gate and the "*" guard to file-derived entries.
func resolveSectionEnv(name string, e *EnvironmentOverride, root string, allowedRoots []string, expand func(string) string, warnf func(string, ...interface{})) ([]string, map[string]string) {
	overwrite := map[string]string{}
	var allow []string

	// Files first (array order, last wins for overwrite; union for allow).
	for _, entry := range e.EnvFile {
		fileOverwrite, fileAllow, ok := loadEnvFile(name, entry, root, allowedRoots, expand, warnf)
		if !ok {
			continue
		}
		// Dotenv values are literal text; the overwrite map holds templates,
		// so each is stored as one that renders the value unchanged.
		keys := make([]string, 0, len(fileOverwrite))
		for k := range fileOverwrite {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := fileOverwrite[k]
			if err := policy.CheckOverwriteKey(k); err != nil {
				warnf("%s.environment.env_file %q: %v; skipping", name, entry, err)
				continue
			}
			if ref := policy.ShellVarRef(v); ref != "" {
				warnf("%s.environment.env_file %q: %s=%q is used literally (env files are not interpolated); for the host's value set %s under environment.overwrite as '{{ env %q }}...'", name, entry, k, v, k, ref)
			}
			overwrite[k] = policy.LiteralTemplate(v)
		}
		for _, a := range fileAllow {
			if strings.TrimSpace(a) == "*" {
				warnf("%s.environment.env_file %q: entry %q matches every host variable; skipping (use specific names or scoped globs like APP_*)", name, entry, a)
				continue
			}
			allow = appendUniqueString(allow, a)
		}
	}

	// Inline overwrite beats file values on conflict. A project token in an
	// inline value is the root, inserted as a template literal (dotenv values
	// above stay literal text, tokens included).
	for k, v := range e.Overwrite {
		overwrite[k] = policy.ReplaceProjectTokens(v, root, root)
	}
	// Inline allow unions with file-derived allow.
	allow = appendUniqueString(allow, e.Allow...)

	return allow, overwrite
}

// loadEnvFile resolves, gates, reads, and parses a single env_file entry.
// The returned ok is false (with a warning already emitted) when the file is
// outside the filesystem allowlist, missing, escapes via symlink, or cannot be
// parsed — all non-fatal.
func loadEnvFile(section, entry, root string, allowedRoots []string, expand func(string) string, warnf func(string, ...interface{})) (map[string]string, []string, bool) {
	// {project_root} first, before env expansion.
	p := ExpandProjectRoot(entry, root)
	p = expand(p)
	if p == "" {
		warnf("%s.environment.env_file %q: expands to an empty path; skipping", section, entry)
		return nil, nil, false
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	p = filepath.Clean(p)

	// Resolve symlinks so the gate sees the real target (a symlink inside an
	// allowed directory cannot point the read at a file outside it).
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		warnf("%s.environment.env_file %q: cannot access %s: %v; skipping", section, entry, p, err)
		return nil, nil, false
	}
	if !pathUnderAny(real, allowedRoots) {
		warnf("%s.environment.env_file %q: %s is not under any filesystem.rw/ro mount; skipping", section, entry, real)
		return nil, nil, false
	}

	data, err := os.ReadFile(real)
	if err != nil {
		warnf("%s.environment.env_file %q: read %s: %v; skipping", section, entry, real, err)
		return nil, nil, false
	}
	overwrite, allow, err := parseDotenv(data)
	if err != nil {
		warnf("%s.environment.env_file %q: %s: %v; skipping", section, entry, real, err)
		return nil, nil, false
	}
	return overwrite, allow, true
}

// expandHostRoots expands the host (source) side of the given mount lists into
// concrete host paths (applying $VAR/~ and glob expansion), used as the roots
// an env_file must live under. Empty expansions are dropped.
func expandHostRoots(lists [][]policy.Mount, expand func(string) string) []string {
	var roots []string
	for _, list := range lists {
		for _, m := range list {
			h := expand(m.Host)
			if h == "" {
				continue
			}
			if strings.ContainsAny(h, "*?[") {
				matches, err := filepath.Glob(h)
				if err != nil {
					continue
				}
				for _, match := range matches {
					roots = append(roots, filepath.Clean(match))
				}
				continue
			}
			roots = append(roots, filepath.Clean(h))
		}
	}
	return roots
}

// pathUnderAny reports whether path equals or is nested under any of roots.
// All inputs are assumed already cleaned.
func pathUnderAny(path string, roots []string) bool {
	for _, r := range roots {
		if path == r || strings.HasPrefix(path, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// parseDotenv parses a minimal dotenv format:
//   - blank lines and lines beginning with '#' are ignored;
//   - a leading "export " is stripped;
//   - "KEY=VALUE" sets an overwrite (value may be single- or double-quoted);
//   - a bare "KEY" (no '=') is an allow entry (may be a scoped glob like APP_*).
//
// No variable interpolation is performed inside the file. A "KEY=VALUE" line
// with an empty key is an error (which the caller turns into skip+warn).
func parseDotenv(data []byte) (map[string]string, []string, error) {
	overwrite := map[string]string{}
	var allow []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "export "); ok {
			line = strings.TrimSpace(rest)
		}
		if eq := strings.IndexByte(line, '='); eq >= 0 {
			key := strings.TrimSpace(line[:eq])
			if key == "" {
				return nil, nil, fmt.Errorf("line %d: empty variable name", lineNo)
			}
			overwrite[key] = unquote(strings.TrimSpace(line[eq+1:]))
		} else {
			allow = appendUniqueString(allow, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	return overwrite, allow, nil
}

// unquote strips a single matching pair of surrounding single or double quotes.
func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// mergeMapProjectWins returns a new map that is base overlaid with project,
// with project values winning on key conflict. Used for the append-section
// overwrite merge (the workspace is more specific than the profile).
func mergeMapProjectWins(base, project map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(project))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range project {
		out[k] = v
	}
	return out
}
