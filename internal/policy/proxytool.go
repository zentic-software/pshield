// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"text/template"
)

// ProxyToolDir is the subdirectory of the config and share dirs holding
// proxy-tool files (e.g. /usr/share/pshield/proxy/ssh.yaml).
const ProxyToolDir = "proxy"

// ProxyTool is a proxy-tool file: the wiring that makes one family of
// clients (ssh, ...) use pshield's proxy. A profile or workspace enables it
// with `proxy_tools: [<name>]`.
//
// A proxy tool may only generate files (filesystem.ro content mounts). It
// cannot list hosts, mount host paths, or pass environment through (its
// templates have no env function), so enabling one never widens what a
// sandbox can reach or read: every connection still needs a network.allow
// entry.
type ProxyTool struct {
	Filesystem struct {
		RO []Mount `yaml:"ro"`
	} `yaml:"filesystem"`
}

// LoadProxyTool loads proxy/<name>.yaml (or .yml), checking configDir before
// shareDir like Resolve. Unknown keys and anything but content mounts are
// load errors.
func LoadProxyTool(configDir, shareDir, name string) (*ProxyTool, string, error) {
	if err := validateToolName(name); err != nil {
		return nil, "", fmt.Errorf("proxy tool %q: %w", name, err)
	}
	for _, dir := range []string{configDir, shareDir} {
		if dir == "" {
			continue
		}
		for _, ext := range profileExts {
			p := filepath.Join(dir, ProxyToolDir, name+ext)
			data, err := os.ReadFile(p)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, p, fmt.Errorf("proxy tool %q: %w", name, err)
			}
			t, err := parseProxyTool(p, data)
			return t, p, err
		}
	}
	return nil, "", fmt.Errorf("proxy tool %q: no %s/%s.yaml in %s or %s", name, ProxyToolDir, name, configDir, shareDir)
}

func parseProxyTool(p string, data []byte) (*ProxyTool, error) {
	var t ProxyTool
	if err := decodeStrict(data, &t); err != nil {
		return nil, fmt.Errorf("parse %q: %w", p, err)
	}
	for _, m := range t.Filesystem.RO {
		if !m.IsContent {
			return nil, fmt.Errorf("parse %q: filesystem.ro: %q: a proxy tool may only generate files (content mounts), not mount host paths", p, m.Host)
		}
		if err := checkNoProjectRoot("filesystem.ro", []Mount{m}); err != nil {
			return nil, fmt.Errorf("parse %q: %w", p, err)
		}
		funcs := ContentFuncs(ContentParams{})
		delete(funcs, "env")
		if _, err := template.New("").Funcs(funcs).Parse(m.Content); err != nil {
			return nil, fmt.Errorf("parse %q: filesystem.ro %q: %w (a proxy tool cannot use env: it would copy host values into the sandbox)", p, m.Sandbox, err)
		}
	}
	return &t, nil
}

// ApplyProxyTools merges every tool in cfg.ProxyTools into cfg (content
// mounts appended to filesystem.ro, deduplicated). The launcher calls it once
// the profile, its includes, and the workspace layers have settled the list.
func ApplyProxyTools(cfg *Config, configDir, shareDir string) error {
	for _, name := range cfg.ProxyTools {
		t, _, err := LoadProxyTool(configDir, shareDir, name)
		if err != nil {
			return err
		}
		cfg.Filesystem.RO = appendUniqueMounts(cfg.Filesystem.RO, t.Filesystem.RO...)
	}
	return nil
}
