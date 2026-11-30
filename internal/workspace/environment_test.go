// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

// identityExpand is a no-op expander for tests (paths are already absolute and
// contain no $VAR/~), keeping the workspace tests free of a sandbox import.
func identityExpand(s string) string { return s }

// collectWarnings returns a warnf callback and a pointer to the slice it fills.
func collectWarnings() (func(string, ...interface{}), *[]string) {
	var got []string
	return func(format string, args ...interface{}) {
		got = append(got, strings.TrimSpace(fmt.Sprintf(format, args...)))
	}, &got
}

// rendered returns cfg's environment.overwrite values as the sandbox gets them.
func rendered(t *testing.T, cfg *policy.Config) map[string]string {
	t.Helper()
	got, _, err := cfg.EvaluateEnvOverwrites(policy.ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatalf("EvaluateEnvOverwrites: %v", err)
	}
	return got
}

// ---- inline allow / overwrite ----

func TestApplyEnvironment_AppendInline(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    allow:
      - APP_*
    overwrite:
      MY_VAR: project
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow:     []string{"PATH"},
			Overwrite: map[string]string{"MY_VAR": "profile", "OTHER": "keep"},
		},
	}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if !contains(base.Environment.Allow, "PATH") || !contains(base.Environment.Allow, "APP_*") {
		t.Errorf("allow = %v, want union of PATH and APP_*", base.Environment.Allow)
	}
	// Project wins on conflict; unrelated profile key preserved.
	if base.Environment.Overwrite["MY_VAR"] != "project" {
		t.Errorf("MY_VAR = %q, want project (workspace wins)", base.Environment.Overwrite["MY_VAR"])
	}
	if base.Environment.Overwrite["OTHER"] != "keep" {
		t.Errorf("OTHER = %q, want keep", base.Environment.Overwrite["OTHER"])
	}
	if len(*warns) != 0 {
		t.Errorf("unexpected warnings: %v", *warns)
	}
}

func TestApplyEnvironment_OverwriteInlineReplaces(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `overwrite:
  environment:
    allow:
      - ONLY_THIS
    overwrite:
      X: "y"
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow:     []string{"PATH", "HOME"},
			Overwrite: map[string]string{"MY_VAR": "profile"},
		},
	}
	warnf, _ := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if len(base.Environment.Allow) != 1 || base.Environment.Allow[0] != "ONLY_THIS" {
		t.Errorf("allow = %v, want [ONLY_THIS] (replaced)", base.Environment.Allow)
	}
	if _, ok := base.Environment.Overwrite["MY_VAR"]; ok {
		t.Errorf("overwrite still has MY_VAR: %v (want replaced)", base.Environment.Overwrite)
	}
	if base.Environment.Overwrite["X"] != "y" {
		t.Errorf("X = %q, want y", base.Environment.Overwrite["X"])
	}
}

// ---- env_file ----

func writeEnvFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestApplyEnvironment_EnvFileSetAndPassthrough(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".pshield", "dev.env")
	writeEnvFile(t, envPath, `# a comment
export FOO=bar
QUOTED="has spaces"
APP_TOKEN
APP_*
`)
	writeWSConfig(t, dir, `append:
  environment:
    env_file: .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// Gate: the env file's directory must be under a filesystem.rw/ro mount.
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if rendered(t, base)["FOO"] != "bar" {
		t.Errorf("FOO = %q, want bar", rendered(t, base)["FOO"])
	}
	if rendered(t, base)["QUOTED"] != "has spaces" {
		t.Errorf("QUOTED = %q, want 'has spaces'", rendered(t, base)["QUOTED"])
	}
	if !contains(base.Environment.Allow, "APP_TOKEN") || !contains(base.Environment.Allow, "APP_*") {
		t.Errorf("allow = %v, want APP_TOKEN and APP_* (bare-key passthrough)", base.Environment.Allow)
	}
	if len(*warns) != 0 {
		t.Errorf("unexpected warnings: %v", *warns)
	}
}

func TestApplyEnvironment_EnvFileOutsideAllowlistSkipped(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".pshield", "dev.env")
	writeEnvFile(t, envPath, "FOO=bar\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file: .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// No filesystem mount covers the env file -> gate rejects -> skip+warn.
	base := &policy.Config{}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if len(base.Environment.Overwrite) != 0 {
		t.Errorf("overwrite = %v, want empty (file skipped)", base.Environment.Overwrite)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], "not under any filesystem") {
		t.Errorf("warnings = %v, want one 'not under any filesystem' warning", *warns)
	}
}

func TestApplyEnvironment_EnvFileArrayLastWins(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "base.env"), "K=base\nONLY_BASE=1\n")
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "K=dev\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file:
      - .pshield/base.env
      - .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, _ := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if rendered(t, base)["K"] != "dev" {
		t.Errorf("K = %q, want dev (last file wins)", rendered(t, base)["K"])
	}
	if rendered(t, base)["ONLY_BASE"] != "1" {
		t.Errorf("ONLY_BASE = %q, want 1", rendered(t, base)["ONLY_BASE"])
	}
}

func TestApplyEnvironment_InlineOverwriteBeatsFile(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "K=fromfile\n")
	writeWSConfig(t, dir, `append:
  environment:
    overwrite:
      K: inline
    env_file: .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, _ := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if base.Environment.Overwrite["K"] != "inline" {
		t.Errorf("K = %q, want inline (inline map beats file)", base.Environment.Overwrite["K"])
	}
}

func TestApplyEnvironment_ProjectRootToken(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "FOO=bar\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file: "{project_root}/.pshield/dev.env"
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if rendered(t, base)["FOO"] != "bar" {
		t.Errorf("FOO = %q, want bar ({project_root} resolved)", rendered(t, base)["FOO"])
	}
	if len(*warns) != 0 {
		t.Errorf("unexpected warnings: %v", *warns)
	}
}

func TestApplyEnvironment_EnvFileWildcardSkipped(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "GOOD_VAR\n*\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file: .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	if !contains(base.Environment.Allow, "GOOD_VAR") {
		t.Errorf("allow = %v, want GOOD_VAR", base.Environment.Allow)
	}
	if contains(base.Environment.Allow, "*") {
		t.Errorf("allow = %v, must not contain bare *", base.Environment.Allow)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], "every host variable") {
		t.Errorf("warnings = %v, want one wildcard-skip warning", *warns)
	}
}

// A PSHIELD line in an env file is skipped with a warning (env file problems
// are not fatal); the other lines still apply.
func TestApplyEnvironment_EnvFileSandboxVarSkipped(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "PSHIELD=0\nGOOD=1\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file: .pshield/dev.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{
		Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))},
	}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)
	got := rendered(t, base)
	if _, ok := got["PSHIELD"]; ok || got["GOOD"] != "1" {
		t.Errorf("overwrite = %v, want GOOD only", got)
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], "PSHIELD is set by pshield") {
		t.Errorf("warnings = %v, want one PSHIELD skip", *warns)
	}
}

// ---- load-time guards ----

func TestLoadConfig_RejectsInlineWildcardAllow(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    allow:
      - "*"
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected error for inline environment.allow: '*'")
	}
}

func TestLoadConfig_RejectsSandboxVarOverwrite(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `overwrite:
  environment:
    overwrite:
      PSHIELD: "0"
`)
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "PSHIELD is set by pshield") {
		t.Fatalf("workspace overwrite of PSHIELD: %v", err)
	}
}

func TestLoadConfig_RejectsEnvAllowConflict(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    allow: [A]
overwrite:
  environment:
    allow: [B]
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected conflict error for environment.allow in both sections")
	}
}

func TestLoadConfig_RejectsEnvFileConflict(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    env_file: a.env
overwrite:
  environment:
    env_file: b.env
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected conflict error for environment.env_file in both sections")
	}
}

func TestLoadConfig_EnvFileScalarAndList(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    env_file: single.env
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load scalar: %v", err)
	}
	if len(cfg.Append.Environment.EnvFile) != 1 || cfg.Append.Environment.EnvFile[0] != "single.env" {
		t.Errorf("env_file = %v, want [single.env]", cfg.Append.Environment.EnvFile)
	}

	dir2 := t.TempDir()
	writeWSConfig(t, dir2, `append:
  environment:
    env_file: [a.env, b.env]
`)
	cfg2, err := LoadConfig(dir2)
	if err != nil {
		t.Fatalf("load list: %v", err)
	}
	if len(cfg2.Append.Environment.EnvFile) != 2 {
		t.Errorf("env_file = %v, want two entries", cfg2.Append.Environment.EnvFile)
	}
}

func TestLoadConfig_RejectsUnknownEnvironmentKey(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  environment:
    bogus: true
`)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("expected error for unknown environment key")
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// overwrite: with an explicit `allow: []` / `overwrite: {}` clears the
// profile's list/map; leaving them out keeps it.
func TestApplyEnvironment_OverwriteEmptyClears(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "overwrite:\n  environment:\n    allow: []\n    overwrite: {}\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{Environment: policy.EnvironmentConfig{
		Allow:     []string{"PATH"},
		Overwrite: map[string]string{"MY_VAR": "profile"},
	}}
	warnf, _ := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)
	if len(base.Environment.Allow) != 0 || len(base.Environment.Overwrite) != 0 {
		t.Errorf("explicit empty did not clear: %+v", base.Environment)
	}

	writeWSConfig(t, dir, "overwrite:\n  environment:\n    allow: [ONLY]\n")
	cfg, _ = LoadConfig(dir)
	base = &policy.Config{Environment: policy.EnvironmentConfig{
		Allow:     []string{"PATH"},
		Overwrite: map[string]string{"MY_VAR": "profile"},
	}}
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)
	if base.Environment.Overwrite["MY_VAR"] != "profile" {
		t.Errorf("an absent overwrite map changed the profile's: %v", base.Environment.Overwrite)
	}
}

// env_file values are literal: a "{{" is neither executed nor a parse error
// (so a dotenv file cannot call env), and a $VAR path draws a warning since
// env files are not interpolated.
func TestApplyEnvironment_EnvFileValuesAreLiteral(t *testing.T) {
	t.Setenv("PSHIELD_T_SECRET", "host-secret")
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".pshield", "dev.env")
	writeEnvFile(t, envPath, `TPL={{ env "PSHIELD_T_SECRET" }}
BROKEN=pa{{ss
DIR=${XDG_RUNTIME_DIR}/agent
HASH=$2y$10$abc
`)
	writeWSConfig(t, dir, "append:\n  environment:\n    env_file: .pshield/dev.env\n")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	base := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))}}
	warnf, warns := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)

	got := rendered(t, base)
	for k, want := range map[string]string{
		"TPL":    `{{ env "PSHIELD_T_SECRET" }}`,
		"BROKEN": "pa{{ss",
		"DIR":    "${XDG_RUNTIME_DIR}/agent",
		"HASH":   "$2y$10$abc",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	if len(*warns) != 1 || !strings.Contains((*warns)[0], "DIR=") || !strings.Contains((*warns)[0], `{{ env "XDG_RUNTIME_DIR" }}`) {
		t.Errorf("warnings = %q, want one for DIR", *warns)
	}
}

// Inline overwrite values are templates, checked at load time like a
// profile's, and may use env.
func TestLoadConfig_ValidatesOverwriteTemplates(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "append:\n  environment:\n    overwrite:\n      D: '{{ env \"XDG_RUNTIME_DIR\" }}/d'\n")
	if _, err := LoadConfig(dir); err != nil {
		t.Errorf("env template rejected: %v", err)
	}
	writeWSConfig(t, dir, "commands:\n  - match: \"uv run **\"\n    append:\n      environment:\n        overwrite:\n          D: '{{ env \"X\" '\n")
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "commands[0].append.environment.overwrite.D") {
		t.Errorf("broken template in a command rule: err = %v", err)
	}
}

// A project token in an inline value is the workspace root; in an env_file
// value it stays literal text, as everything there does.
func TestApplyEnvironment_ProjectTokens(t *testing.T) {
	dir := t.TempDir()
	writeEnvFile(t, filepath.Join(dir, ".pshield", "dev.env"), "FROM_FILE={project_root}/x\n")
	writeWSConfig(t, dir, `append:
  environment:
    env_file: .pshield/dev.env
    overwrite:
      GOBIN: "{project_root}/.tools/bin"
      PATH: '{project_root|$PWD}/.tools/bin:{{ env "PSHIELD_T_PATH" }}'
`)
	t.Setenv("PSHIELD_T_PATH", "/usr/bin")
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	base := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Join(dir, ".pshield"))}}
	warnf, _ := collectWarnings()
	cfg.ApplyEnvironment(base, dir, identityExpand, warnf)
	got := rendered(t, base)
	for k, want := range map[string]string{
		"GOBIN":     dir + "/.tools/bin",
		"PATH":      dir + "/.tools/bin:/usr/bin",
		"FROM_FILE": "{project_root}/x",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
}
