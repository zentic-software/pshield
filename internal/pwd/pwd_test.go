// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package pwd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- Check ----

func TestCheck_AllowExact(t *testing.T) {
	cfg := &Config{Allow: []string{"/home/user/projects"}}
	if err := Check(cfg, "/home/user/projects"); err != nil {
		t.Errorf("exact allow entry should be permitted: %v", err)
	}
}

func TestCheck_AllowSubdir(t *testing.T) {
	cfg := &Config{Allow: []string{"/home/user/projects"}}
	if err := Check(cfg, "/home/user/projects/myapp"); err != nil {
		t.Errorf("subdir of allow entry should be permitted: %v", err)
	}
}

func TestCheck_AllowDeepSubdir(t *testing.T) {
	cfg := &Config{Allow: []string{"/home/user/projects"}}
	if err := Check(cfg, "/home/user/projects/org/repo/src"); err != nil {
		t.Errorf("deep subdir of allow entry should be permitted: %v", err)
	}
}

func TestCheck_DenyDoesNotBlockSubdir(t *testing.T) {
	// deny "/home/user" must not block "/home/user/projects/myapp".
	cfg := &Config{
		Allow: []string{"/home/user/projects"},
		Deny:  []string{"/home/user"},
	}
	if err := Check(cfg, "/home/user/projects/myapp"); err != nil {
		t.Errorf("deny on parent should not block subdir under allow entry: %v", err)
	}
}

func TestCheck_DenyExactBlocks(t *testing.T) {
	cfg := &Config{
		Allow: []string{"/home/user/projects"},
		Deny:  []string{"/home/user/projects"},
	}
	if err := Check(cfg, "/home/user/projects"); err == nil {
		t.Error("exact deny entry should block even when same path is in allow")
	}
}

func TestCheck_DenyWinsOverAllow(t *testing.T) {
	cfg := &Config{
		Allow: []string{"/home/user"},
		Deny:  []string{"/home/user"},
	}
	if err := Check(cfg, "/home/user"); err == nil {
		t.Error("deny must win over allow for the same path")
	}
}

func TestCheck_NotInAllow(t *testing.T) {
	cfg := &Config{Allow: []string{"/home/user/projects"}}
	if err := Check(cfg, "/tmp/scratch"); err == nil {
		t.Error("path not under any allow entry should be rejected")
	}
}

func TestCheck_ParentOfAllowNotPermitted(t *testing.T) {
	cfg := &Config{Allow: []string{"/home/user/projects"}}
	// "/home/user" is the parent of the allow entry, not a subdir of it.
	if err := Check(cfg, "/home/user"); err == nil {
		t.Error("parent of allow entry should not be permitted")
	}
}

func TestCheck_EmptyAllowDeniesAll(t *testing.T) {
	cfg := &Config{}
	if err := Check(cfg, "/home/user/projects"); err == nil {
		t.Error("empty allow list should deny everything")
	}
}

func TestCheck_AllowExpandsEnvVar(t *testing.T) {
	t.Setenv("HOME", "/home/testuser")
	cfg := &Config{Allow: []string{"$HOME/projects"}}
	if err := Check(cfg, "/home/testuser/projects/myapp"); err != nil {
		t.Errorf("allow entry with $HOME should expand correctly: %v", err)
	}
}

func TestCheck_DenyExpandsEnvVar(t *testing.T) {
	t.Setenv("HOME", "/home/testuser")
	cfg := &Config{
		Allow: []string{"$HOME/projects"},
		Deny:  []string{"$HOME/projects"},
	}
	if err := Check(cfg, "/home/testuser/projects"); err == nil {
		t.Error("deny entry with $HOME should expand and block correctly")
	}
}

// ---- Load ----

func TestLoad_MissingFile(t *testing.T) {
	cfg, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("missing config.yaml should not be an error: %v", err)
	}
	if len(cfg.Allow) != 0 || len(cfg.Deny) != 0 {
		t.Error("missing file should return empty config")
	}
}

func TestLoad_ValidFile(t *testing.T) {
	dir := t.TempDir()
	content := "pwd:\n  allow:\n    - /home/user/projects\n  deny:\n    - /home/user\n"
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Allow) != 1 || cfg.Allow[0] != "/home/user/projects" {
		t.Errorf("allow = %v, want [/home/user/projects]", cfg.Allow)
	}
	if len(cfg.Deny) != 1 || cfg.Deny[0] != "/home/user" {
		t.Errorf("deny = %v, want [/home/user]", cfg.Deny)
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(":\t:bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("invalid YAML should return an error")
	}
}

// ---- AddAllow / AddDeny ----

func TestAddAllow_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Allow) != 1 || cfg.Allow[0] != "/home/user/projects" {
		t.Errorf("allow = %v, want [/home/user/projects]", cfg.Allow)
	}
}

func TestAddDeny_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	if err := AddDeny(dir, "/home/user"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Deny) != 1 || cfg.Deny[0] != "/home/user" {
		t.Errorf("deny = %v, want [/home/user]", cfg.Deny)
	}
}

func TestAddAllow_Idempotent(t *testing.T) {
	dir := t.TempDir()
	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}
	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Allow) != 1 {
		t.Errorf("duplicate add should not create duplicate entry; allow = %v", cfg.Allow)
	}
}

func TestAddAllow_AppendToExisting(t *testing.T) {
	dir := t.TempDir()
	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}
	if err := AddAllow(dir, "/home/user/src"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Allow) != 2 {
		t.Errorf("allow = %v, want 2 entries", cfg.Allow)
	}
}

func TestAddAllow_PreservesComments(t *testing.T) {
	dir := t.TempDir()
	initial := "pwd:\n  # Working directories\n  allow:\n    - /home/user/projects # main workspace\n  deny:\n    - /home/user # never bare home\n"
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := AddAllow(dir, "/home/user/src"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)

	for _, comment := range []string{
		"Working directories",
		"main workspace",
		"never bare home",
	} {
		if !strings.Contains(got, comment) {
			t.Errorf("comment %q lost after AddAllow\nfile contents:\n%s", comment, got)
		}
	}

	// New entry should be present.
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range cfg.Allow {
		if e == "/home/user/src" {
			found = true
		}
	}
	if !found {
		t.Errorf("new allow entry not found after AddAllow; allow = %v", cfg.Allow)
	}
}

func TestAddAllow_AddsKeyIfMissing(t *testing.T) {
	dir := t.TempDir()
	// File with only pwd.deny, no allow key.
	initial := "pwd:\n  deny:\n    - /home/user\n"
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Allow) != 1 || cfg.Allow[0] != "/home/user/projects" {
		t.Errorf("allow = %v, want [/home/user/projects]", cfg.Allow)
	}
	// Existing deny entry must be preserved.
	if len(cfg.Deny) != 1 || cfg.Deny[0] != "/home/user" {
		t.Errorf("deny = %v, want [/home/user]", cfg.Deny)
	}
}

func TestAddDeny_FlowStyleBecomesBlock(t *testing.T) {
	dir := t.TempDir()
	initial := "pwd:\n  allow:\n    - /home/user/projects\n  deny: []\n"
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := AddDeny(dir, "/tmp"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)

	if strings.Contains(got, "[") {
		t.Errorf("deny list still in flow style after AddDeny\nfile:\n%s", got)
	}
	if !strings.Contains(got, "- /tmp") {
		t.Errorf("deny entry not in block style\nfile:\n%s", got)
	}
}

func TestAddAllow_FlowStyleBecomesBlock(t *testing.T) {
	dir := t.TempDir()
	// Simulate the shipped template: allow starts as a flow-style empty sequence.
	initial := "pwd:\n  allow: []\n  deny:\n    - /\n"
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := AddAllow(dir, "/home/user/projects"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)

	// Must use block style (- item), not flow style ([item]).
	if strings.Contains(got, "[") {
		t.Errorf("allow list still in flow style after AddAllow\nfile:\n%s", got)
	}
	if !strings.Contains(got, "- /home/user/projects") {
		t.Errorf("allow entry not in block style\nfile:\n%s", got)
	}
}

// yaml.v3 parses a comments-only config.yaml as an empty document and drops
// the comments; the first edit must keep them.
func TestEdits_CommentOnlyFileKeepsComments(t *testing.T) {
	const comments = "# Site-wide pshield configuration.\n#\n# pwd:\n#   allow: [/home/user/projects]\n"
	for name, edit := range map[string]func(dir string) error{
		"AddAllow":         func(dir string) error { return AddAllow(dir, "/home/user/projects") },
		"AddWorkspaceRoot": func(dir string) error { return AddWorkspaceRoot(dir, "/home/user/projects/app") },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, configFile)
			if err := os.WriteFile(p, []byte(comments), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := edit(dir); err != nil {
				t.Fatal(err)
			}
			out, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(string(out), comments) {
				t.Errorf("comments lost:\n%s", out)
			}
		})
	}
}
