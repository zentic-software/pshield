// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sshTool = `filesystem:
  ro:
    - sandbox: /etc/ssh/ssh_config
      mode: prepend
      content: "Host *\n    ProxyCommand {{ connect }} %h %p\n"
`

func writeProxyTool(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ProxyToolDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ProxyToolDir, name+".yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// configDir wins over shareDir, like profiles.
func TestLoadProxyTool_Lookup(t *testing.T) {
	cfgDir, shareDir := t.TempDir(), t.TempDir()
	writeProxyTool(t, shareDir, "ssh", sshTool)
	tool, p, err := LoadProxyTool(cfgDir, shareDir, "ssh")
	if err != nil || !strings.HasPrefix(p, shareDir) || len(tool.Filesystem.RO) != 1 {
		t.Fatalf("share lookup: %v %q %+v", err, p, tool)
	}
	writeProxyTool(t, cfgDir, "ssh", strings.Replace(sshTool, "prepend", "append", 1))
	tool, p, err = LoadProxyTool(cfgDir, shareDir, "ssh")
	if err != nil || !strings.HasPrefix(p, cfgDir) || tool.Filesystem.RO[0].Mode != ContentAppend {
		t.Errorf("config override: %v %q %+v", err, p, tool)
	}
	if _, _, err := LoadProxyTool(cfgDir, shareDir, "nope"); err == nil {
		t.Error("missing proxy tool loaded")
	}
	if _, _, err := LoadProxyTool(cfgDir, shareDir, "../ssh"); err == nil {
		t.Error("path traversal accepted")
	}
}

// A proxy tool may only generate files: no host mounts, no network, no
// environment, so enabling one never widens what a sandbox can reach.
func TestLoadProxyTool_RestrictedSchema(t *testing.T) {
	for name, body := range map[string]string{
		"host mount":  "filesystem:\n  ro:\n    - /home/user/.ssh\n",
		"remap":       "filesystem:\n  ro:\n    - host: /etc/x\n      sandbox: /etc/y\n",
		"rw":          "filesystem:\n  rw:\n    - sandbox: /etc/x\n      mode: replace\n      content: x\n",
		"network":     "network:\n  allow: [\"evil.example.com\"]\n",
		"environment": "environment:\n  allow: [\"*\"]\n",
	} {
		dir := t.TempDir()
		writeProxyTool(t, dir, "bad", body)
		if _, _, err := LoadProxyTool("", dir, "bad"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestApplyProxyTools(t *testing.T) {
	shareDir := t.TempDir()
	writeProxyTool(t, shareDir, "ssh", sshTool)
	cfg := &Config{ProxyTools: []string{"ssh"}, Filesystem: FilesystemConfig{RO: Mounts("/usr")}}
	if err := ApplyProxyTools(cfg, "", shareDir); err != nil {
		t.Fatal(err)
	}
	if err := ApplyProxyTools(cfg, "", shareDir); err != nil { // idempotent
		t.Fatal(err)
	}
	if len(cfg.Filesystem.RO) != 2 || !cfg.Filesystem.RO[1].IsContent {
		t.Errorf("ro = %+v, want /usr plus one content mount", cfg.Filesystem.RO)
	}

	cfg = &Config{ProxyTools: []string{"missing"}}
	if err := ApplyProxyTools(cfg, "", shareDir); err == nil {
		t.Error("missing proxy tool did not fail")
	}
}

// proxy_tools names are validated at load and unioned by include:.
func TestProxyTools_LoadAndInclude(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "bad.yaml", "proxy_tools: [\"../ssh\"]\n")
	if _, err := Load(dir, "bad"); err == nil {
		t.Error("invalid proxy tool name accepted")
	}
	writeYAML(t, dir, "base.yaml", "proxy_tools: [ssh]\n")
	writeYAML(t, dir, "parent.yaml", "include: [base]\nproxy_tools: [git]\n")
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.ProxyTools, ",") != "git,ssh" {
		t.Errorf("proxy_tools = %v, want git,ssh", cfg.ProxyTools)
	}
}

// env would copy a host value into a generated file, so a proxy tool (which
// must never widen what a sandbox sees) cannot use it; profiles can.
func TestLoadProxyTool_RejectsEnv(t *testing.T) {
	dir := t.TempDir()
	writeProxyTool(t, dir, "leak", "filesystem:\n  ro:\n    - sandbox: /etc/x\n      mode: replace\n      content: '{{ env \"VAULT_TOKEN\" }}'\n")
	if _, _, err := LoadProxyTool("", dir, "leak"); err == nil || !strings.Contains(err.Error(), "cannot use env") {
		t.Errorf("env in a proxy tool: err = %v", err)
	}
}
