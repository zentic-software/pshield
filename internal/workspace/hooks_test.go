// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

const hookRuleYAML = `commands:
  - match: "make www-preview"
    hooks:
      lock: [compose.yaml]
      pre:
        - run: [docker, compose, -f, "{locked:compose.yaml}", up]
          timeout: 2m
      post:
        - run: [docker, compose, -f, "{locked:compose.yaml}", down]
          lock: [Makefile]
`

func loadHookRule(t *testing.T, root, doc string) *CommandRule {
	t.Helper()
	writeWSConfig(t, root, doc)
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cfg.MatchRule("make", []string{"www-preview"})
	if r == nil || !r.HasHooks() {
		t.Fatalf("no rule with hooks matched: %+v", r)
	}
	return r
}

func writeFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func TestHooks_Load(t *testing.T) {
	root := t.TempDir()
	r := loadHookRule(t, root, hookRuleYAML)
	if r.File() != filepath.Join(root, ConfigPath) {
		t.Errorf("File() = %q", r.File())
	}
	if got := r.Hooks.Pre[0].TimeoutDuration().String(); got != "2m0s" {
		t.Errorf("timeout = %s", got)
	}
	if got := r.Hooks.Post[0].TimeoutDuration(); got != DefaultHookTimeout {
		t.Errorf("default timeout = %s", got)
	}
	if got, want := r.Locks(root), []string{"Makefile", "compose.yaml"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Locks = %v, want %v", got, want)
	}
}

func TestHooks_LoadFromIncludedFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [commands.yaml]\n")
	writeFile(t, filepath.Join(root, ConfigDir, "commands.yaml"), hookRuleYAML, 0o644)
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := cfg.MatchRule("make", []string{"www-preview"})
	if r == nil || !r.HasHooks() {
		t.Fatal("hooks from an included file were lost in the merge")
	}
	if r.File() != filepath.Join(root, ConfigDir, "commands.yaml") {
		t.Errorf("File() = %q, want the included file", r.File())
	}
}

func TestHooks_Invalid(t *testing.T) {
	cases := []struct{ name, hooks, want string }{
		{"string run", `pre: [{run: "docker compose up"}]`, "must be a list of arguments"},
		{"empty run", `pre: [{run: []}]`, "needs a command"},
		{"no hooks", `lock: [a]`, "needs at least one pre or post hook"},
		{"relative argv0 path", `pre: [{run: [./x.sh]}]`, "must be a bare name"},
		{"unlocked workspace program", `pre: [{run: ["{project_root}/scripts/up.sh"]}]`, "not locked"},
		{"workspace program via ..", `post: [{run: ["{project_root}/.pshield/../up.sh"]}]`, "not locked"},
		{"absolute lock", `lock: [/etc/passwd]
      pre: [{run: [true]}]`, "relative to the workspace root"},
		{"dotdot lock", `pre: [{run: [true], lock: [../x]}]`, "inside the workspace root"},
		{"unclean lock", `pre: [{run: [true], lock: [./x]}]`, "clean path"},
		{"glob lock", `pre: [{run: [true], lock: ["*.yaml"]}]`, "literal file path"},
		{"bad locked token", `pre: [{run: [cat, "{locked:../x}"]}]`, "inside the workspace root"},
		{"unterminated token", `pre: [{run: [cat, "{locked:x"]}]`, "unterminated"},
		{"reserved env", `pre: [{run: [true], env: {PSHIELD_RUN: x}}]`, "reserved"},
		{"bad env name", `pre: [{run: [true], env: {"A-B": x}}]`, "not a valid variable name"},
		{"relative cwd", `pre: [{run: [true], cwd: sub}]`, "must be absolute"},
		{"timeout range", `pre: [{run: [true], timeout: 2h}]`, "out of range"},
		{"timeout syntax", `pre: [{run: [true], timeout: soon}]`, "timeout"},
		{"unknown key", `pre: [{run: [true], shell: true}]`, "shell"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeWSConfig(t, root, "commands:\n  - match: make\n    hooks:\n      "+c.hooks+"\n")
			_, err := LoadConfig(root)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

// A hook's program in the sandbox-writable tree could be rewritten before it
// runs on the host, so only .pshield/ (read-only in every sandbox), a locked
// copy, or a path outside the workspace may be run.
func TestSec_HooksRefuseUnlockedWorkspaceProgram(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{
		`["` + filepath.Join(root, "scripts", "up.sh") + `"]`,
		`["` + root + `"]`,
		`["/` + root + `/up.sh"]`,
		`["` + link + `/up.sh"]`,
		`["` + link + `/.pshield/../up.sh"]`,
	} {
		writeWSConfig(t, root, "commands:\n  - match: make\n    hooks:\n      pre: [{run: "+run+"}]\n")
		if _, err := LoadConfig(root); err == nil || !strings.Contains(err.Error(), "not locked") {
			t.Errorf("run: %s: err = %v, want a refusal", run, err)
		}
	}
	for _, run := range []string{
		`["{project_root}/.pshield/up.sh"]`,
		`["{locked:scripts/up.sh}"]`,
		`[/usr/bin/docker, compose, -f, "{project_root}/compose.yaml", up]`,
		`["` + root + `-other/up.sh"]`,
	} {
		writeWSConfig(t, root, "commands:\n  - match: make\n    hooks:\n      pre: [{run: "+run+"}]\n")
		if _, err := LoadConfig(root); err != nil {
			t.Errorf("run: %s: %v", run, err)
		}
	}
}

func TestHooks_RuleHash(t *testing.T) {
	root := t.TempDir()
	base := loadHookRule(t, root, hookRuleYAML).RuleHash()

	// Comments and formatting do not change it.
	reformatted := "# a comment\n" + strings.ReplaceAll(hookRuleYAML, `"make www-preview"`, `'make www-preview'  # same`)
	if got := loadHookRule(t, root, reformatted).RuleHash(); got != base {
		t.Error("a comment or quoting change changed the rule hash")
	}
	// Every part of the definition does.
	for name, doc := range map[string]string{
		"match":   strings.Replace(hookRuleYAML, `"make www-preview"`, `["make www-preview", "make www-*"]`, 1),
		"argv":    strings.Replace(hookRuleYAML, "up]", "up, -d]", 1),
		"lock":    strings.Replace(hookRuleYAML, "lock: [compose.yaml]", "lock: [compose.yaml, .env]", 1),
		"timeout": strings.Replace(hookRuleYAML, "timeout: 2m", "timeout: 3m", 1),
		"env":     strings.Replace(hookRuleYAML, "timeout: 2m", "timeout: 2m\n          env: {A: b}", 1),
		"cwd":     strings.Replace(hookRuleYAML, "timeout: 2m", "timeout: 2m\n          cwd: /tmp", 1),
	} {
		if got := loadHookRule(t, root, doc).RuleHash(); got == base {
			t.Errorf("changing %s did not change the rule hash", name)
		}
	}
}

func TestHooks_LocksIncludePshieldScripts(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ConfigDir, "hooks", "up.sh"), "#!/bin/sh\n", 0o755)
	writeFile(t, filepath.Join(root, ConfigDir, "compose.env"), "A=b\n", 0o644)
	r := loadHookRule(t, root, `commands:
  - match: "make www-preview"
    hooks:
      pre:
        - run: ["{project_root}/.pshield/hooks/up.sh", "--env-file={project_root}/.pshield/compose.env", .pshield/missing]
`)
	if got, want := r.Locks(root), []string{".pshield/compose.env", ".pshield/hooks/up.sh"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Locks = %v, want %v", got, want)
	}
}

func TestReadLockedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "sub", "a.yaml"), "x: 1\n", 0o644)
	writeFile(t, filepath.Join(root, "run.sh"), "#!/bin/sh\n", 0o755)
	f, err := ReadLockedFile(root, "sub/a.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Data) != "x: 1\n" || f.Exec {
		t.Errorf("got %+v", f)
	}
	x, err := ReadLockedFile(root, "run.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !x.Exec || !strings.HasSuffix(x.Sum(), " +x") {
		t.Errorf("executable not recorded: %+v %s", x, x.Sum())
	}
	if x.Sum() == (&LockedFile{Data: x.Data}).Sum() {
		t.Error("the execute bit does not change the sum")
	}

	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "secret"), "s\n", 0o600)
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", MaxLockedFileSize+1)
	writeFile(t, filepath.Join(root, "big"), big, 0o644)

	for rel, want := range map[string]string{
		"link":           "is a symlink",
		"dirlink/secret": "dirlink is a symlink",
		"dir":            "not a regular file",
		"big":            "larger than",
		"nope":           "does not exist",
		"sub/nope/x":     "does not exist",
	} {
		_, err := ReadLockedFile(root, rel)
		var lf *LockedFileError
		if !errors.As(err, &lf) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want a LockedFileError mentioning %q", rel, err, want)
			continue
		}
		if lf.Missing != (want == "does not exist") {
			t.Errorf("%s: Missing = %v", rel, lf.Missing)
		}
	}
}

func TestCheckHooks(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "compose.yaml"), "services: {}\n", 0o644)
	writeFile(t, filepath.Join(root, "Makefile"), "all:\n", 0o644)
	r := loadHookRule(t, root, hookRuleYAML)

	hint := func(err error) string {
		var he *HookError
		if !errors.As(err, &he) {
			t.Fatalf("err = %v, want a HookError", err)
		}
		return he.Hint
	}

	_, err := r.CheckHooks(root, nil)
	if err == nil || !strings.Contains(err.Error(), "not approved") || !strings.Contains(hint(err), approveHint) {
		t.Fatalf("unapproved: err = %v", err)
	}

	files, err := r.ReadLocks(root)
	if err != nil {
		t.Fatal(err)
	}
	approvals := []policy.HookApproval{{Rule: "sha256:other"}, r.Approval(files)}
	got, err := r.CheckHooks(root, approvals)
	if err != nil {
		t.Fatalf("approved: %v", err)
	}
	if len(got) != 2 || got[1].Path != "compose.yaml" || string(got[1].Data) != "services: {}\n" {
		t.Errorf("files = %+v", got)
	}

	writeFile(t, filepath.Join(root, "compose.yaml"), "services: {evil: {}}\n", 0o644)
	_, err = r.CheckHooks(root, approvals)
	if err == nil || !strings.Contains(err.Error(), "compose.yaml has changed") || !strings.Contains(hint(err), "approve again") {
		t.Errorf("changed file: err = %v", err)
	}

	writeFile(t, filepath.Join(root, "compose.yaml"), "services: {}\n", 0o755)
	if _, err := r.CheckHooks(root, approvals); err == nil {
		t.Error("a chmod +x of a locked file was not detected")
	}

	if err := os.Remove(filepath.Join(root, "compose.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err = r.CheckHooks(root, approvals)
	if err == nil || !strings.Contains(err.Error(), "does not exist") || !strings.Contains(hint(err), "restore it") {
		t.Errorf("missing file: err = %v", err)
	}

	if err := os.Symlink(filepath.Join(root, "Makefile"), filepath.Join(root, "compose.yaml")); err != nil {
		t.Fatal(err)
	}
	_, err = r.CheckHooks(root, approvals)
	if err == nil || !strings.Contains(hint(err), "fix it first") {
		t.Errorf("symlinked file: err = %v", err)
	}
}

func TestExpandHookArg(t *testing.T) {
	for in, want := range map[string]string{
		"{locked:compose.yaml}":                  "/snap/compose.yaml",
		"--file={locked:a/b.yaml}":               "--file=/snap/a/b.yaml",
		"{project_root}/x {locked:y} {locked:z}": "/root/x /snap/y /snap/z",
		"${HOME}/{unrelated}":                    "${HOME}/{unrelated}",
	} {
		if got := ExpandHookArg(in, "/root", "/snap"); got != want {
			t.Errorf("ExpandHookArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLookHookBinary(t *testing.T) {
	if p, err := LookHookBinary("/opt/x/tool"); err != nil || p != "/opt/x/tool" {
		t.Errorf("path: %q, %v", p, err)
	}
	p, err := LookHookBinary("sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/bin/") {
		t.Errorf("sh resolved to %q, outside the system path", p)
	}
	// The user's PATH is not consulted.
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pshield-test-planted"), "#!/bin/sh\n", 0o755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if p, err := LookHookBinary("pshield-test-planted"); err == nil {
		t.Errorf("found %q through PATH", p)
	}
}
