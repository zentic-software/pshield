// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"path/filepath"
	"strings"
	"testing"
)

// Every vendor profile in config/ must load (including its includes), so a
// schema change cannot ship a profile that fails at run time.
func TestVendorProfilesLoad(t *testing.T) {
	const dir = "../../config"
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vendor profiles found: %v", err)
	}
	for _, f := range files {
		if filepath.Base(f) == "config.yaml" {
			continue
		}
		if _, _, _, err := LoadProfile(dir, dir, f); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
}

// Every vendor proxy tool in config/proxy/ must load.
func TestVendorProxyToolsLoad(t *testing.T) {
	files, err := filepath.Glob("../../config/proxy/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no vendor proxy tools found: %v", err)
	}
	for _, f := range files {
		name, _ := ProfileBaseName(filepath.Base(f))
		if _, _, err := LoadProxyTool("", "../../config", name); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
}

// claude.yaml enables the ssh proxy tool, which prepends a ProxyCommand to
// the sandbox's /etc/ssh/ssh_config.
func TestVendorClaudeSSHProxyTool(t *testing.T) {
	cfg, _, _, err := LoadProfile("../../config", "../../config", "../../config/claude.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyProxyTools(cfg, "", "../../config"); err != nil {
		t.Fatal(err)
	}
	for _, m := range cfg.Filesystem.RO {
		if m.IsContent && m.Sandbox == "/etc/ssh/ssh_config" {
			if m.Mode != ContentPrepend || !strings.Contains(m.Content, "ProxyCommand {{ connect }} %h %p") {
				t.Errorf("ssh_config entry = %+v", m)
			}
			return
		}
	}
	t.Error("claude.yaml (via proxy_tools: [ssh]) has no /etc/ssh/ssh_config content mount")
}
