// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

// ---- FindRoot ----

func TestFindRoot_CwdIsRoot(t *testing.T) {
	got := FindRoot("/home/user/app", []string{"/home/user/app"})
	if got != "/home/user/app" {
		t.Errorf("FindRoot = %q, want /home/user/app", got)
	}
}

func TestFindRoot_CwdUnderRoot(t *testing.T) {
	got := FindRoot("/home/user/app/src/main", []string{"/home/user/app"})
	if got != "/home/user/app" {
		t.Errorf("FindRoot = %q, want /home/user/app", got)
	}
}

func TestFindRoot_NoMatch(t *testing.T) {
	got := FindRoot("/tmp/scratch", []string{"/home/user/app"})
	if got != "" {
		t.Errorf("FindRoot = %q, want empty", got)
	}
}

func TestFindRoot_ClosestAncestorWins(t *testing.T) {
	// Nested workspaces: the closest registered root at or above cwd wins.
	roots := []string{"/home/user", "/home/user/app"}
	got := FindRoot("/home/user/app/sub", roots)
	if got != "/home/user/app" {
		t.Errorf("FindRoot = %q, want /home/user/app (closest)", got)
	}
}

func TestFindRoot_ResolvesSymlinkedCwd(t *testing.T) {
	// Registration stores the real path; the shell may report a symlinked
	// spelling of the same directory.
	real := t.TempDir()
	if err := os.MkdirAll(filepath.Join(real, "app", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(real, "app")
	if got := FindRoot(filepath.Join(link, "app", "sub"), []string{root}); got != root {
		t.Errorf("FindRoot via symlink = %q, want %q", got, root)
	}
}

func TestFindRoot_SiblingNotMatched(t *testing.T) {
	// /home/user/app must not match /home/user/apple.
	got := FindRoot("/home/user/apple", []string{"/home/user/app"})
	if got != "" {
		t.Errorf("FindRoot = %q, want empty (sibling, not subpath)", got)
	}
}

func TestFindRoot_Empty(t *testing.T) {
	if got := FindRoot("/home/user", nil); got != "" {
		t.Errorf("FindRoot(nil roots) = %q, want empty", got)
	}
}

// ---- CheckDuplicate ----

func TestCheckDuplicate_Unique(t *testing.T) {
	if err := CheckDuplicate("/home/user/app", []string{"/home/user/other"}); err != nil {
		t.Errorf("unrelated workspaces should not conflict: %v", err)
	}
}

func TestCheckDuplicate_Duplicate(t *testing.T) {
	if err := CheckDuplicate("/home/user/app/", []string{"/home/user/app"}); err == nil {
		t.Error("duplicate workspace should be rejected")
	}
}

func TestCheckDuplicate_NestingAllowed(t *testing.T) {
	for _, tc := range []struct{ newRoot, existing string }{
		{"/home/user/app/sub", "/home/user/app"}, // descendant
		{"/home/user", "/home/user/app"},         // ancestor
		{"/home/user/apple", "/home/user/app"},   // sibling
	} {
		if err := CheckDuplicate(tc.newRoot, []string{tc.existing}); err != nil {
			t.Errorf("CheckDuplicate(%q, [%q]) = %v, want nil", tc.newRoot, tc.existing, err)
		}
	}
}

// ---- LoadConfig ----

func writeWSConfig(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ConfigPath), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	cfg, err := LoadConfig(t.TempDir())
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected empty config, got nil")
	}
	if len(cfg.Append.Network.Allow) != 0 || len(cfg.Overwrite.Network.Allow) != 0 {
		t.Error("missing file should yield empty config")
	}
}

func TestLoadConfig_RejectsSymlinkedConfigDir(t *testing.T) {
	root := t.TempDir()
	elsewhere := t.TempDir()
	writeWSConfig(t, elsewhere, "")
	if err := os.Symlink(filepath.Join(elsewhere, ConfigDir), filepath.Join(root, ConfigDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(root); err == nil {
		t.Error("LoadConfig should reject a symlinked .pshield directory")
	}
}

func TestLoadConfig_RejectsSymlinkedConfigFile(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "evil.yaml")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, ConfigPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(root); err == nil {
		t.Error("LoadConfig should reject a symlinked config.yaml")
	}
}

func TestLoadConfig_RejectsHardLinkedConfigFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "")
	if err := os.Link(filepath.Join(root, ConfigPath), filepath.Join(root, "alias.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(root); err == nil {
		t.Error("LoadConfig should reject a config.yaml with a second hard link")
	}
}

func TestLoadConfig_Append(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  network:
    allow:
      - "tcp://staging.example.com:443"
  forward_sandbox_to_host: [3000]
  forward_host_to_sandbox: [5432]
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Append.Network.Allow) != 1 || cfg.Append.Network.Allow[0] != "tcp://staging.example.com:443" {
		t.Errorf("append.network.allow = %v", cfg.Append.Network.Allow)
	}
	if len(cfg.Append.ForwardSandboxToHost) != 1 || cfg.Append.ForwardSandboxToHost[0] != 3000 {
		t.Errorf("append.forward_sandbox_to_host = %v", cfg.Append.ForwardSandboxToHost)
	}
	if len(cfg.Append.ForwardHostToSandbox) != 1 || cfg.Append.ForwardHostToSandbox[0] != 5432 {
		t.Errorf("append.forward_host_to_sandbox = %v", cfg.Append.ForwardHostToSandbox)
	}
}

func TestLoadConfig_Overwrite(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `overwrite:
  network:
    allow:
      - "tcp://only.example.com:443"
  forward_sandbox_to_host: [9000]
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Overwrite.Network.Allow) != 1 || cfg.Overwrite.Network.Allow[0] != "tcp://only.example.com:443" {
		t.Errorf("overwrite.network.allow = %v", cfg.Overwrite.Network.Allow)
	}
	if len(cfg.Overwrite.ForwardSandboxToHost) != 1 || cfg.Overwrite.ForwardSandboxToHost[0] != 9000 {
		t.Errorf("overwrite.forward_sandbox_to_host = %v", cfg.Overwrite.ForwardSandboxToHost)
	}
}

func TestLoadConfig_RejectsUnknownTopLevelKey(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "filesystem:\n  rw:\n    - /etc\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("unknown top-level key should be rejected")
	}
}

func TestLoadConfig_RejectsUnknownNestedKey(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  filesystem:\n    bogus:\n      - /etc\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("unknown nested key should be rejected")
	}
}

func TestLoadConfig_FilesystemAppendAndOverwrite(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  filesystem:
    rw:
      - /home/user/.config/packer
    dev_bind:
      - /dev/dri
overwrite:
  filesystem:
    ro:
      - /opt/only-this
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Append.Filesystem.RW) != 1 || cfg.Append.Filesystem.RW[0].Host != "/home/user/.config/packer" {
		t.Errorf("append.filesystem.rw = %v", cfg.Append.Filesystem.RW)
	}
	if len(cfg.Append.Filesystem.DevBind) != 1 || cfg.Append.Filesystem.DevBind[0].Host != "/dev/dri" {
		t.Errorf("append.filesystem.dev_bind = %v", cfg.Append.Filesystem.DevBind)
	}
	if len(cfg.Overwrite.Filesystem.RO) != 1 || cfg.Overwrite.Filesystem.RO[0].Host != "/opt/only-this" {
		t.Errorf("overwrite.filesystem.ro = %v", cfg.Overwrite.Filesystem.RO)
	}
}

func TestLoadConfig_RejectsFilesystemConflict(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  filesystem:
    rw:
      - /a
overwrite:
  filesystem:
    rw:
      - /b
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Error("filesystem.rw in both append and overwrite should be rejected")
	}
}

func TestCheckFilesystemMounts_RejectsPshieldDir(t *testing.T) {
	root := "/home/user/project"
	id := func(s string) string { return s }
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"rw exact .pshield", Config{Append: Section{Filesystem: FilesystemOverride{RW: policy.Mounts(root + "/.pshield")}}}},
		{"rw config file", Config{Append: Section{Filesystem: FilesystemOverride{RW: policy.Mounts(root + "/.pshield/config.yaml")}}}},
		{"ro .pshield", Config{Overwrite: Section{Filesystem: FilesystemOverride{RO: policy.Mounts(root + "/.pshield")}}}},
		{"dev_bind under .pshield", Config{Append: Section{Filesystem: FilesystemOverride{DevBind: policy.Mounts(root + "/.pshield/sub")}}}},
	} {
		if err := tc.cfg.CheckFilesystemMounts(root, id); err == nil {
			t.Errorf("%s: expected rejection", tc.name)
		}
	}
}

func TestCheckFilesystemMounts_AllowsOtherPaths(t *testing.T) {
	root := "/home/user/project"
	id := func(s string) string { return s }
	cfg := Config{Append: Section{Filesystem: FilesystemOverride{
		RW:      policy.Mounts(root, root+"/sub", "/home/user/.config/packer"),
		RO:      policy.Mounts("/opt/data"),
		DevBind: policy.Mounts("/dev/dri"),
	}}}
	if err := cfg.CheckFilesystemMounts(root, id); err != nil {
		t.Errorf("legitimate mounts should pass: %v", err)
	}
}

func TestLoadConfig_FilesystemRemap(t *testing.T) {
	// The {host, sandbox} remap form must load under the strict decoder.
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  filesystem:
    ro:
      - host: /host/agent-gh
        sandbox: /home/tool/.config/gh
      - /plain/path
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Append.Filesystem.RO) != 2 {
		t.Fatalf("ro = %v, want 2 entries", cfg.Append.Filesystem.RO)
	}
	m := cfg.Append.Filesystem.RO[0]
	if m.Host != "/host/agent-gh" || m.Sandbox != "/home/tool/.config/gh" {
		t.Errorf("remap = %+v", m)
	}
	if p := cfg.Append.Filesystem.RO[1]; p.Host != "/plain/path" || p.Sandbox != "/plain/path" {
		t.Errorf("plain entry = %+v", p)
	}
}

func TestCheckFilesystemMounts_RemapKeysOnSandbox(t *testing.T) {
	root := "/home/user/project"
	id := func(s string) string { return s }

	// A remap whose SANDBOX side targets .pshield is rejected (it would shadow
	// the read-only bind), regardless of the host source.
	bad := Config{Append: Section{Filesystem: FilesystemOverride{
		RO: []policy.Mount{{Host: "/somewhere/else", Sandbox: root + "/.pshield/config.yaml"}},
	}}}
	if err := bad.CheckFilesystemMounts(root, id); err == nil {
		t.Error("remap targeting .pshield sandbox-side should be rejected")
	}

	// A remap whose HOST side is under .pshield but destination is elsewhere is
	// allowed — the guard is about the sandbox destination only.
	ok := Config{Append: Section{Filesystem: FilesystemOverride{
		RO: []policy.Mount{{Host: root + "/.pshield/data", Sandbox: "/opt/data"}},
	}}}
	if err := ok.CheckFilesystemMounts(root, id); err != nil {
		t.Errorf("remap with non-.pshield destination should pass: %v", err)
	}
}

func TestLoadConfig_RejectsBareFields(t *testing.T) {
	// network.allow / forward_sandbox_to_host belong under append: or
	// overwrite:, never at the top level.
	dir := t.TempDir()
	writeWSConfig(t, dir, "forward_sandbox_to_host: [3000]\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("bare forward_sandbox_to_host at top level should be rejected")
	}
}

func TestLoadConfig_RejectsPrivilegedPortAppend(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  forward_sandbox_to_host: [80]\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("privileged port in append should be rejected")
	}
}

func TestLoadConfig_RejectsPrivilegedPortOverwrite(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "overwrite:\n  forward_host_to_sandbox: [22]\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("privileged port in overwrite should be rejected")
	}
}

func TestLoadConfig_RejectsConflict(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  forward_sandbox_to_host: [3000]
overwrite:
  forward_sandbox_to_host: [4000]
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Error("same field in both append and overwrite should be rejected")
	}
}

func TestLoadConfig_NetworkAllowValidated(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  network:\n    allow: [\"udp://staging.example.com\"]\n")
	_, err := LoadConfig(dir)
	if err == nil || !strings.Contains(err.Error(), "append.network.allow[0]") {
		t.Errorf("err = %v, want an append.network.allow[0] error", err)
	}

	dir = t.TempDir()
	writeWSConfig(t, dir, "append:\n  network:\n    allow: [\"tcp://staging.example.com:[80,443]\", \"udp://dns.example.com:53\"]\n")
	if _, err := LoadConfig(dir); err != nil {
		t.Errorf("valid rules rejected: %v", err)
	}
}

func TestLoadConfig_ContentMountsROOnly(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  filesystem:\n    ro:\n      - sandbox: /etc/x\n        mode: replace\n        content: hi\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("ro content mount rejected: %v", err)
	}
	if m := cfg.Append.Filesystem.RO[0]; !m.IsContent || m.Content != "hi" {
		t.Errorf("ro[0] = %+v", m)
	}

	dir = t.TempDir()
	writeWSConfig(t, dir, "append:\n  filesystem:\n    rw:\n      - sandbox: /etc/x\n        mode: replace\n        content: hi\n")
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "only valid under filesystem.ro") {
		t.Errorf("rw content mount: err = %v", err)
	}
}

func TestLoadConfig_NetworkConflictDetected(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  network:
    allow:
      - "tcp://a.example.com:443"
overwrite:
  network:
    allow:
      - "tcp://b.example.com:443"
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Error("network.allow conflict should be rejected")
	}
}

func TestLoadConfig_MixedSectionsNoConflict(t *testing.T) {
	// Append one field and overwrite a different one — valid.
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  network:
    allow:
      - "tcp://staging.example.com:443"
overwrite:
  forward_sandbox_to_host: [9000]
`)
	if _, err := LoadConfig(dir); err != nil {
		t.Errorf("mixed sections (different fields) should be allowed: %v", err)
	}
}

func TestLoadConfig_EmptyFile(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("empty file should not error: %v", err)
	}
	if cfg == nil {
		t.Fatal("expected empty config")
	}
}

// ---- Apply ----

func TestApply_FilesystemAppendUnions(t *testing.T) {
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW:      policy.Mounts("$PWD", "/home/user/.npm"),
			RO:      policy.Mounts("/usr/lib"),
			DevBind: policy.Mounts("/dev/dri"),
		},
	}
	ws := &Config{Append: Section{Filesystem: FilesystemOverride{
		RW:      policy.Mounts("/home/user/.config/packer", "/home/user/.npm"), // dup deduped
		RO:      policy.Mounts("/opt/data"),
		DevBind: policy.Mounts("/dev/kvm"),
	}}}
	ws.Apply(cfg)
	wantRW := []string{"$PWD", "/home/user/.npm", "/home/user/.config/packer"}
	if !equalStrings(mountHosts(cfg.Filesystem.RW), wantRW) {
		t.Errorf("filesystem.rw = %v, want %v", cfg.Filesystem.RW, wantRW)
	}
	if !equalStrings(mountHosts(cfg.Filesystem.RO), []string{"/usr/lib", "/opt/data"}) {
		t.Errorf("filesystem.ro = %v", cfg.Filesystem.RO)
	}
	if !equalStrings(mountHosts(cfg.Filesystem.DevBind), []string{"/dev/dri", "/dev/kvm"}) {
		t.Errorf("filesystem.dev_bind = %v", cfg.Filesystem.DevBind)
	}
}

func TestApply_FilesystemOverwriteReplaces(t *testing.T) {
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RW: policy.Mounts("$PWD", "/home/user/.npm")}}
	ws := &Config{Overwrite: Section{Filesystem: FilesystemOverride{RW: policy.Mounts("/srv/only")}}}
	ws.Apply(cfg)
	if !equalStrings(mountHosts(cfg.Filesystem.RW), []string{"/srv/only"}) {
		t.Errorf("filesystem.rw = %v, want [/srv/only]", cfg.Filesystem.RW)
	}
}

func TestApply_OverwriteReplaces(t *testing.T) {
	cfg := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"original.example.com"}},
		ForwardSandboxToHost: []int{9000},
		ForwardHostToSandbox: []int{9001},
	}
	ws := &Config{
		Overwrite: Section{
			Network:              NetworkOverride{Allow: []string{"override.example.com"}},
			ForwardSandboxToHost: []int{3000, 3001},
			ForwardHostToSandbox: []int{5432},
		},
	}
	ws.Apply(cfg)
	if len(cfg.Network.Allow) != 1 || cfg.Network.Allow[0] != "override.example.com" {
		t.Errorf("network.allow = %v, want [override.example.com]", cfg.Network.Allow)
	}
	if len(cfg.ForwardSandboxToHost) != 2 || cfg.ForwardSandboxToHost[0] != 3000 || cfg.ForwardSandboxToHost[1] != 3001 {
		t.Errorf("forward_sandbox_to_host = %v, want [3000 3001]", cfg.ForwardSandboxToHost)
	}
	if len(cfg.ForwardHostToSandbox) != 1 || cfg.ForwardHostToSandbox[0] != 5432 {
		t.Errorf("forward_host_to_sandbox = %v", cfg.ForwardHostToSandbox)
	}
}

func TestApply_AppendUnions(t *testing.T) {
	cfg := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"registry.npmjs.org"}},
		ForwardSandboxToHost: []int{3000},
		ForwardHostToSandbox: []int{5432},
	}
	ws := &Config{
		Append: Section{
			Network:              NetworkOverride{Allow: []string{"staging.example.com"}},
			ForwardSandboxToHost: []int{3001},
			ForwardHostToSandbox: []int{6379},
		},
	}
	ws.Apply(cfg)
	if len(cfg.Network.Allow) != 2 || cfg.Network.Allow[0] != "registry.npmjs.org" || cfg.Network.Allow[1] != "staging.example.com" {
		t.Errorf("network.allow = %v, want [registry.npmjs.org staging.example.com]", cfg.Network.Allow)
	}
	if len(cfg.ForwardSandboxToHost) != 2 || cfg.ForwardSandboxToHost[0] != 3000 || cfg.ForwardSandboxToHost[1] != 3001 {
		t.Errorf("forward_sandbox_to_host = %v, want [3000 3001]", cfg.ForwardSandboxToHost)
	}
	if len(cfg.ForwardHostToSandbox) != 2 {
		t.Errorf("forward_host_to_sandbox = %v, want 2 entries", cfg.ForwardHostToSandbox)
	}
}

func TestApply_AppendDeduplicates(t *testing.T) {
	cfg := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"a.example.com", "b.example.com"}},
		ForwardSandboxToHost: []int{3000, 3001},
	}
	ws := &Config{
		Append: Section{
			Network:              NetworkOverride{Allow: []string{"b.example.com", "c.example.com"}},
			ForwardSandboxToHost: []int{3001, 3002},
		},
	}
	ws.Apply(cfg)
	if len(cfg.Network.Allow) != 3 {
		t.Errorf("network.allow = %v, want 3 unique entries", cfg.Network.Allow)
	}
	if len(cfg.ForwardSandboxToHost) != 3 {
		t.Errorf("forward_sandbox_to_host = %v, want 3 unique entries", cfg.ForwardSandboxToHost)
	}
}

func TestApply_EmptyLeavesProfile(t *testing.T) {
	cfg := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"keep.example.com"}},
		ForwardSandboxToHost: []int{9000},
		ForwardHostToSandbox: []int{9001},
	}
	ws := &Config{}
	ws.Apply(cfg)
	if len(cfg.Network.Allow) != 1 || cfg.Network.Allow[0] != "keep.example.com" {
		t.Errorf("network.allow should be untouched: %v", cfg.Network.Allow)
	}
	if len(cfg.ForwardSandboxToHost) != 1 || cfg.ForwardSandboxToHost[0] != 9000 {
		t.Errorf("forward_sandbox_to_host should be untouched: %v", cfg.ForwardSandboxToHost)
	}
	if len(cfg.ForwardHostToSandbox) != 1 || cfg.ForwardHostToSandbox[0] != 9001 {
		t.Errorf("forward_host_to_sandbox should be untouched: %v", cfg.ForwardHostToSandbox)
	}
}

func TestLoadConfig_KeepProxyEnvOverwrite(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "overwrite:\n  network:\n    keep_proxy_env_on_share_net: true\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Overwrite.Network.KeepProxyEnvOnShareNet == nil || *cfg.Overwrite.Network.KeepProxyEnvOnShareNet != true {
		t.Errorf("overwrite.network.keep_proxy_env_on_share_net = %v, want true", cfg.Overwrite.Network.KeepProxyEnvOnShareNet)
	}
}

func TestLoadConfig_RejectsKeepProxyEnvInAppend(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  network:\n    keep_proxy_env_on_share_net: true\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("keep_proxy_env_on_share_net in append: should be rejected")
	}
}

func TestApply_KeepProxyEnvOverwrite(t *testing.T) {
	cfg := &policy.Config{Network: policy.NetworkConfig{KeepProxyEnvOnShareNet: false}}
	tr := true
	ws := &Config{Overwrite: Section{Network: NetworkOverride{KeepProxyEnvOnShareNet: &tr}}}
	ws.Apply(cfg)
	if !cfg.Network.KeepProxyEnvOnShareNet {
		t.Error("expected KeepProxyEnvOnShareNet to be set true")
	}
}

func TestLoadConfig_ShareAppendNet(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  share: [net]\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Append.Share) != 1 || cfg.Append.Share[0] != "net" {
		t.Errorf("append.share = %v", cfg.Append.Share)
	}
}

func TestLoadConfig_ShareRejectsUnknownNamespace(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  share: [bogus]\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("unknown namespace should be rejected")
	}
}

func TestLoadConfig_ShareConflictDetected(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  share: [net]\noverwrite:\n  share: [pid]\n")
	if _, err := LoadConfig(dir); err == nil {
		t.Error("share in both append and overwrite should be rejected")
	}
}

func TestApply_ShareAppendUnions(t *testing.T) {
	cfg := &policy.Config{Share: []string{"pid"}}
	ws := &Config{Append: Section{Share: []string{"net", "pid"}}}
	ws.Apply(cfg)
	if len(cfg.Share) != 2 {
		t.Errorf("share = %v, want 2 entries (pid + net deduplicated)", cfg.Share)
	}
	has := func(v string) bool {
		for _, s := range cfg.Share {
			if s == v {
				return true
			}
		}
		return false
	}
	if !has("pid") || !has("net") {
		t.Errorf("share missing expected values: %v", cfg.Share)
	}
}

func TestApply_ShareOverwriteReplaces(t *testing.T) {
	cfg := &policy.Config{Share: []string{"pid", "ipc"}}
	ws := &Config{Overwrite: Section{Share: []string{"net"}}}
	ws.Apply(cfg)
	if len(cfg.Share) != 1 || cfg.Share[0] != "net" {
		t.Errorf("share = %v, want [net]", cfg.Share)
	}
}

func TestApply_PartialMix(t *testing.T) {
	// Append one field, overwrite another — both should take effect.
	cfg := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"registry.npmjs.org"}},
		ForwardSandboxToHost: []int{9000},
	}
	ws := &Config{
		Append: Section{
			Network: NetworkOverride{Allow: []string{"staging.example.com"}},
		},
		Overwrite: Section{
			ForwardSandboxToHost: []int{3000},
		},
	}
	ws.Apply(cfg)
	if len(cfg.Network.Allow) != 2 {
		t.Errorf("network.allow = %v, want 2 entries (append)", cfg.Network.Allow)
	}
	if len(cfg.ForwardSandboxToHost) != 1 || cfg.ForwardSandboxToHost[0] != 3000 {
		t.Errorf("forward_sandbox_to_host = %v, want [3000] (overwrite)", cfg.ForwardSandboxToHost)
	}
}

// ---- EnsureDir ----

func TestEnsureDir_CreatesBoth(t *testing.T) {
	root := t.TempDir()
	if err := EnsureDir(root); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, ConfigDir))
	if err != nil || !info.IsDir() {
		t.Errorf("expected .pshield/ directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ConfigPath)); err != nil {
		t.Errorf("expected config.yaml to exist: %v", err)
	}
}

func TestEnsureDir_PreservesExistingFile(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	existing := []byte("append:\n  forward_sandbox_to_host: [3000]\n")
	if err := os.WriteFile(filepath.Join(root, ConfigPath), existing, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(root); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(root, ConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(existing) {
		t.Errorf("file was overwritten: %q", got)
	}
}

func mountHosts(ms []policy.Mount) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Host
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestLoadConfig_ProxyTools(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  proxy_tools: [ssh]\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	pcfg := &policy.Config{ProxyTools: []string{"git"}}
	cfg.Apply(pcfg)
	if strings.Join(pcfg.ProxyTools, ",") != "git,ssh" {
		t.Errorf("append: proxy_tools = %v", pcfg.ProxyTools)
	}

	writeWSConfig(t, dir, "overwrite:\n  proxy_tools: [ssh]\n")
	cfg, _ = LoadConfig(dir)
	pcfg = &policy.Config{ProxyTools: []string{"git"}}
	cfg.Apply(pcfg)
	if strings.Join(pcfg.ProxyTools, ",") != "ssh" {
		t.Errorf("overwrite: proxy_tools = %v", pcfg.ProxyTools)
	}

	for _, y := range []string{
		"append:\n  proxy_tools: [\"../x\"]\n",
		"append:\n  proxy_tools: [ssh]\noverwrite:\n  proxy_tools: [git]\n",
	} {
		writeWSConfig(t, dir, y)
		if _, err := LoadConfig(dir); err == nil {
			t.Errorf("%q accepted", y)
		}
	}
}

// An explicit empty list under overwrite: replaces the profile's list with
// nothing; an absent (or valueless) field leaves it alone.
func TestApply_OverwriteEmptyClears(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `overwrite:
  network:
    allow: []
  filesystem:
    rw: []
    ro: []
    dev_bind: []
  forward_sandbox_to_host: []
  forward_host_to_sandbox: []
  share: []
  proxy_tools: []
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := &policy.Config{
		Network:              policy.NetworkConfig{Allow: []string{"tcp://a.example.com:443"}},
		Filesystem:           policy.FilesystemConfig{RW: policy.Mounts("$PWD"), RO: policy.Mounts("/usr"), DevBind: policy.Mounts("/dev/dri")},
		ForwardSandboxToHost: []int{3000},
		ForwardHostToSandbox: []int{5432},
		Share:                []string{"pid"},
		ProxyTools:           []string{"ssh"},
	}
	cfg.Apply(p)
	if len(p.Network.Allow)+len(p.Filesystem.RW)+len(p.Filesystem.RO)+len(p.Filesystem.DevBind)+
		len(p.ForwardSandboxToHost)+len(p.ForwardHostToSandbox)+len(p.Share)+len(p.ProxyTools) != 0 {
		t.Errorf("explicit [] did not clear every list: %+v", p)
	}
	if p.Network.Allow == nil {
		t.Error("network.allow must be an empty list (deny-all sidecar), not unset")
	}

	// Absent and valueless fields change nothing.
	writeWSConfig(t, dir, "overwrite:\n  share:\n  network: {}\n")
	cfg, err = LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	p = &policy.Config{Network: policy.NetworkConfig{Allow: []string{"tcp://a.example.com:443"}}, Share: []string{"pid"}}
	cfg.Apply(p)
	if len(p.Network.Allow) != 1 || len(p.Share) != 1 {
		t.Errorf("absent fields changed the profile: %+v", p)
	}
}

// A field present in both sections conflicts even when one side is [].
func TestLoadConfig_EmptyListStillConflicts(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  proxy_tools: [ssh]\noverwrite:\n  proxy_tools: []\n")
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "proxy_tools appears in both") {
		t.Errorf("err = %v, want a conflict", err)
	}
}
