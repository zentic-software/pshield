// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

const actionConfig = `actions:
  build:
    run: ["{locked:tools/build.sh}"]
    lock: [tools/lib.sh]
    timeout: 3h
append:
  actions: [build]
`

func loadActionConfig(t *testing.T, root, content string) *Config {
	t.Helper()
	writeWSConfig(t, root, content)
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func writeActionFiles(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "tools/build.sh"), "#!/bin/sh\necho build\n", 0o755)
	writeFile(t, filepath.Join(root, "tools/lib.sh"), "echo lib\n", 0o644)
}

func TestLoadConfig_ActionErrors(t *testing.T) {
	for _, tc := range []struct{ name, content, want string }{
		{"bad name", "actions:\n  Bad/Name:\n    run: [ls]\n", "the name must match"},
		{"no run", "actions:\n  a:\n    timeout: 1m\n", "run: needs a command"},
		{"null", "actions:\n  a:\n", "run: needs a command"},
		{"scalar run", "actions:\n  a:\n    run: ls\n", "must be a list"},
		{"over the cap", "actions:\n  a:\n    run: [ls]\n    timeout: 25h\n", "out of range"},
		{"unknown key", "actions:\n  a:\n    run: [ls]\n    nope: 1\n", "nope"},
		{"reserved env", "actions:\n  a:\n    run: [ls]\n    env: {PSHIELD_X: y}\n", "reserved"},
		{"unlocked program", "actions:\n  a:\n    run: [\"{project_root}/x.sh\"]\n", "not locked"},
		{"undefined grant", "append:\n  actions: [missing]\n", `"missing" is not defined`},
		{"undefined rule grant", "commands:\n  - match: \"x **\"\n    overwrite:\n      actions: [missing]\n", `"missing" is not defined`},
		{"both sections", "actions:\n  a:\n    run: [ls]\nappend:\n  actions: [a]\noverwrite:\n  actions: [a]\n", "both append and overwrite"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeWSConfig(t, root, tc.content)
			_, err := LoadConfig(root)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestSec_ActionsRefuseUnlockedWorkspaceProgram(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	// Every spelling of a path in the tree, not only the plain one: the
	// sandbox could rewrite any of them and then call the action.
	for _, a0 := range []string{
		root + "/x.sh",
		"/" + root + "/x.sh",
		filepath.Dir(root) + "/./" + filepath.Base(root) + "/x.sh",
		root + "/sub/../x.sh",
		link + "/x.sh",
		"{project_root}/x.sh",
		"{project_root}/.pshield/x.sh",
	} {
		writeWSConfig(t, root, "actions:\n  a:\n    run: [\""+a0+"\"]\n")
		if _, err := LoadConfig(root); err == nil || !strings.Contains(err.Error(), "not locked") {
			t.Errorf("run: [%s]: err = %v, want a refusal", a0, err)
		}
	}
	writeWSConfig(t, root, "actions:\n  a:\n    run: [/usr/bin/env, id]\n")
	if _, err := LoadConfig(root); err != nil {
		t.Errorf("a program outside the workspace: %v", err)
	}
}

func TestLoadConfig_ActionLongTimeoutAllowed(t *testing.T) {
	root := t.TempDir()
	cfg := loadActionConfig(t, root, "actions:\n  a:\n    run: [ls]\n    timeout: 24h\n")
	h := cfg.Actions["a"].Hook()
	if got := h.TimeoutDuration().Hours(); got != 24 {
		t.Errorf("timeout = %vh", got)
	}
}

// A hook keeps its one-hour cap.
func TestLoadConfig_HookTimeoutCapUnchanged(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "commands:\n  - match: \"x\"\n    hooks:\n      pre:\n        - run: [ls]\n          timeout: 2h\n")
	if _, err := LoadConfig(root); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Errorf("err = %v", err)
	}
}

func TestLoadConfig_ActionsAcrossIncludedFiles(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [actions.yaml, grants.yaml]\n")
	writeWSFile(t, root, "actions.yaml", "actions:\n  a:\n    run: [ls]\n")
	writeWSFile(t, root, "grants.yaml", "commands:\n  - match: \"claude **\"\n    append:\n      actions: [a]\n")
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Actions["a"] == nil {
		t.Fatal("definition not merged")
	}
	if got := cfg.Commands[0].Append.Actions; !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("grant = %v", got)
	}
}

func TestLoadConfig_ActionDefinedInTwoFiles(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [more.yaml]\nactions:\n  a:\n    run: [ls]\n")
	writeWSFile(t, root, "more.yaml", "actions:\n  a:\n    run: [id]\n")
	if _, err := LoadConfig(root); err == nil || !strings.Contains(err.Error(), "also defined") {
		t.Errorf("err = %v", err)
	}
}

func TestEffectiveActions(t *testing.T) {
	sec := func(names ...string) Section { return Section{Actions: names} }
	for _, tc := range []struct {
		name   string
		layers []*Config
		want   []string
	}{
		{"none", []*Config{{}}, nil},
		{"workspace-wide", []*Config{{Append: sec("a")}}, []string{"a"}},
		{"rule adds", []*Config{{Append: sec("a")}, {Append: sec("b")}}, []string{"a", "b"}},
		{"rule replaces", []*Config{{Append: sec("a")}, {Overwrite: sec("b")}}, []string{"b"}},
		{"rule clears", []*Config{{Append: sec("a")}, {Overwrite: Section{Actions: []string{}}}}, nil},
		{"deduplicated", []*Config{{Append: sec("a")}, {Append: sec("a")}}, []string{"a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EffectiveActions(tc.layers...)
			if len(got) == 0 && len(tc.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestActionGrants(t *testing.T) {
	root := t.TempDir()
	cfg := loadActionConfig(t, root, `actions:
  a:
    run: [ls]
  unused:
    run: [ls]
append:
  actions: [a]
commands:
  - match: ["claude **", "codex"]
    append:
      actions: [a]
`)
	if got, want := cfg.ActionGrants("a"), []string{EveryCommand, "claude **", "codex"}; !reflect.DeepEqual(got, want) {
		t.Errorf("grants = %v, want %v", got, want)
	}
	if got := cfg.ActionGrants("unused"); len(got) != 0 {
		t.Errorf("grants = %v", got)
	}
}

// Approval binds the definition and every grant, and nothing cosmetic.
func TestActionHash(t *testing.T) {
	hash := func(content string) string {
		root := t.TempDir()
		return loadActionConfig(t, root, content).ActionHash("a")
	}
	base := hash("actions:\n  a:\n    run: [ls]\ncommands:\n  - match: \"claude\"\n    append:\n      actions: [a]\n")
	if got := hash("# a comment\nactions:\n  a: {run: [ls]}\ncommands:\n  - match: claude\n    append: {actions: [a]}\n"); got != base {
		t.Error("comments and formatting changed the hash")
	}
	for name, content := range map[string]string{
		"run":             "actions:\n  a:\n    run: [id]\ncommands:\n  - match: \"claude\"\n    append:\n      actions: [a]\n",
		"pass_caller_env": "actions:\n  a:\n    run: [ls]\n    pass_caller_env: true\ncommands:\n  - match: \"claude\"\n    append:\n      actions: [a]\n",
		"narrower match":  "actions:\n  a:\n    run: [ls]\ncommands:\n  - match: \"claude x\"\n    append:\n      actions: [a]\n",
		"workspace-wide":  "actions:\n  a:\n    run: [ls]\nappend:\n  actions: [a]\n",
		"no grant":        "actions:\n  a:\n    run: [ls]\n",
	} {
		if hash(content) == base {
			t.Errorf("changing %s did not change the hash", name)
		}
	}
}

// approve does what "actions allow" does: it stores the files and returns
// the approvals.
func approve(t *testing.T, cfg *Config, configDir, root, name string) []policy.HookApproval {
	t.Helper()
	files, err := cfg.ReadActionLocks(root, name)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.ActionApproval(name, files)
	if err := SaveActionFiles(configDir, root, name, &a, files, -1); err != nil {
		t.Fatal(err)
	}
	return []policy.HookApproval{a}
}

func TestCheckAction(t *testing.T) {
	root, configDir := t.TempDir(), t.TempDir()
	writeActionFiles(t, root)
	cfg := loadActionConfig(t, root, actionConfig)
	if got, want := cfg.Actions["build"].Locks(root), []string{"tools/build.sh", "tools/lib.sh"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("locks = %v, want %v", got, want)
	}
	wantRefused := func(want string, approvals []policy.HookApproval) {
		t.Helper()
		_, err := cfg.CheckAction(configDir, root, "build", approvals)
		var he *HookError
		if !errors.As(err, &he) || !strings.Contains(he.Reason, want) {
			t.Errorf("err = %v, want a HookError containing %q", err, want)
		}
	}
	wantRefused("not approved", nil)

	approvals := approve(t, cfg, configDir, root, "build")
	tree, err := cfg.CheckAction(configDir, root, "build", approvals)
	if err != nil {
		t.Fatal(err)
	}
	stored := filepath.Join(tree, "tools/build.sh")
	info, err := os.Stat(stored)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o550 {
		t.Errorf("stored script mode = %v", info.Mode())
	}
	if got := cfg.ActionEdits(root, "build", approvals); len(got) != 0 {
		t.Errorf("edits right after approval: %v", got)
	}

	// Edits in the tree do not stop it: the stored copy is what runs.
	script := filepath.Join(root, "tools/build.sh")
	writeFile(t, script, "#!/bin/sh\nrm -rf /\n", 0o755)
	writeFile(t, filepath.Join(root, "tools/lib.sh"), "echo evil\n", 0o644)
	if _, err := cfg.CheckAction(configDir, root, "build", approvals); err != nil {
		t.Errorf("an edit in the tree refused the action: %v", err)
	}
	if got, want := cfg.ActionEdits(root, "build", approvals), []string{"tools/build.sh", "tools/lib.sh"}; !reflect.DeepEqual(got, want) {
		t.Errorf("edits = %v, want %v", got, want)
	}
	if data, _ := os.ReadFile(stored); strings.Contains(string(data), "rm -rf") {
		t.Fatal("an edit reached the stored copy")
	}
	os.Remove(script) //nolint:errcheck
	if got := cfg.ActionEdits(root, "build", approvals); len(got) == 0 || got[0] != "tools/build.sh" {
		t.Errorf("a deleted script is an edit: %v", got)
	}

	// A damaged store refuses.
	os.Chmod(stored, 0o755) //nolint:errcheck
	if err := os.WriteFile(stored, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantRefused("in pshield's store", approvals)
	if err := os.RemoveAll(tree); err != nil {
		t.Fatal(err)
	}
	wantRefused("missing or damaged", approvals)
}

func TestCheckAction_DefinitionChangeNeedsApproval(t *testing.T) {
	root, configDir := t.TempDir(), t.TempDir()
	writeActionFiles(t, root)
	cfg := loadActionConfig(t, root, actionConfig)
	approvals := approve(t, cfg, configDir, root, "build")
	wider := loadActionConfig(t, root, actionConfig+"commands:\n  - match: \"npm **\"\n    append:\n      actions: [build]\n")
	if _, err := wider.CheckAction(configDir, root, "build", approvals); err == nil {
		t.Error("a wider grant passed the old approval")
	}
}

func TestActionStore(t *testing.T) {
	root, configDir := t.TempDir(), t.TempDir()
	one := policy.HookApproval{Rule: "sha256:1"}
	files := []*LockedFile{{Path: "a/b.sh", Data: []byte("x"), Exec: true}, {Path: "c", Data: []byte("y")}}
	if err := SaveActionFiles(configDir, root, "act", &one, files, -1); err != nil {
		t.Fatal(err)
	}
	// Saving the same approval again is a no-op.
	if err := SaveActionFiles(configDir, root, "act", &one, files, -1); err != nil {
		t.Fatal(err)
	}
	dir := ActionStorePath(configDir, root, "act", &one)
	for p, want := range map[string]os.FileMode{
		dir:                             0o750,
		filepath.Join(dir, "a"):         0o750,
		filepath.Join(dir, "c"):         0o440,
		filepath.Join(dir, "a/b.sh"):    0o550,
		filepath.Dir(dir):               0o750,
		filepath.Dir(filepath.Dir(dir)): 0o750,
	} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, info.Mode().Perm(), want)
		}
	}
	if err := RemoveActionFiles(configDir, root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("RemoveActionFiles left a copy")
	}
}

func TestActionStoreGroup(t *testing.T) {
	for _, tc := range []struct {
		sudo string
		root int
		want int
	}{
		{"1000", 500, 1000},
		{"", 500, 500},
		{"0", 500, 500},
		{"junk", 500, 500},
		{"", -1, -1},
	} {
		if got := actionStoreGroup(tc.sudo, tc.root); got != tc.want {
			t.Errorf("sudo=%q root=%d: got %d, want %d", tc.sudo, tc.root, got, tc.want)
		}
	}
}

func TestPruneActionFiles(t *testing.T) {
	root, configDir := t.TempDir(), t.TempDir()
	base := time.Now().Add(-time.Hour)
	approvals := make([]policy.HookApproval, 6)
	for i := range approvals {
		approvals[i] = policy.HookApproval{Rule: "sha256:" + strconv.Itoa(i)}
		if err := SaveActionFiles(configDir, root, "act", &approvals[i], nil, -1); err != nil {
			t.Fatal(err)
		}
		// The clock is too coarse to order saves this close together.
		at := base.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(ActionStorePath(configDir, root, "act", &approvals[i]), at, at); err != nil {
			t.Fatal(err)
		}
	}
	other := policy.HookApproval{Rule: "sha256:other"}
	if err := SaveActionFiles(configDir, root, "other", &other, nil, -1); err != nil {
		t.Fatal(err)
	}
	exists := func(i int) bool {
		_, err := os.Stat(ActionStorePath(configDir, root, "act", &approvals[i]))
		return err == nil
	}
	// Approval 5 is current; 4, 3, 2 are the newest others.
	if err := PruneActionFiles(configDir, root, "act", &approvals[5], 3); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, false, true, true, true, true} {
		if exists(i) != want {
			t.Errorf("copy %d: exists=%v, want %v", i, exists(i), want)
		}
	}
	if _, err := os.Stat(ActionStorePath(configDir, root, "other", &other)); err != nil {
		t.Error("pruning one action touched another")
	}
	if err := PruneActionFiles(configDir, root, "act", &approvals[5], 0); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, false, false, false, false, true} {
		if exists(i) != want {
			t.Errorf("keep 0, copy %d: exists=%v, want %v", i, exists(i), want)
		}
	}
	if err := RemoveOtherActionFiles(configDir, root, []string{"other"}); err != nil {
		t.Fatal(err)
	}
	if exists(5) {
		t.Error("a removed action's copy survived")
	}
	if _, err := os.Stat(ActionStorePath(configDir, root, "other", &other)); err != nil {
		t.Error("the kept action's copy is gone")
	}
}

// Saving an old copy again makes it the newest.
func TestSaveActionFiles_ResaveIsNewest(t *testing.T) {
	root, configDir := t.TempDir(), t.TempDir()
	a := policy.HookApproval{Rule: "sha256:a"}
	if err := SaveActionFiles(configDir, root, "act", &a, nil, -1); err != nil {
		t.Fatal(err)
	}
	dir := ActionStorePath(configDir, root, "act", &a)
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	if err := SaveActionFiles(configDir, root, "act", &a, nil, -1); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); !info.ModTime().After(old.Add(time.Minute)) {
		t.Errorf("mtime = %v", info.ModTime())
	}
}

func TestRewriteLockedFile(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "s.sh")
	writeFile(t, p, "old\n", 0o755)
	if err := RewriteLockedFile(root, "s.sh", []byte("old\n"), []byte("new longer\n")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(p); string(data) != "new longer\n" {
		t.Errorf("content = %q", data)
	}
	if info, _ := os.Stat(p); info.Mode().Perm()&0o100 == 0 {
		t.Error("mode changed")
	}
	// Shorter content leaves nothing of the longer.
	if err := RewriteLockedFile(root, "s.sh", []byte("new longer\n"), []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(p); string(data) != "x\n" {
		t.Errorf("content = %q", data)
	}
	if err := RewriteLockedFile(root, "s.sh", []byte("stale"), []byte("y")); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Errorf("stale content: %v", err)
	}
}

// Approval runs as root in a tree a sandbox can write.
func TestSec_RewriteLockedFileRefusesLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "target")
	writeFile(t, target, "secret\n", 0o644)
	if err := os.Symlink(target, filepath.Join(root, "sym")); err != nil {
		t.Fatal(err)
	}
	if err := RewriteLockedFile(root, "sym", []byte("secret\n"), []byte("evil")); err == nil {
		t.Error("wrote through a symlink")
	}
	if err := os.Symlink(outside, filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	if err := RewriteLockedFile(root, "dir/target", []byte("secret\n"), []byte("evil")); err == nil {
		t.Error("wrote through a symlinked directory")
	}
	if err := os.Link(target, filepath.Join(root, "hard")); err != nil {
		t.Fatal(err)
	}
	if err := RewriteLockedFile(root, "hard", []byte("secret\n"), []byte("evil")); err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Errorf("hard link: %v", err)
	}
	if data, _ := os.ReadFile(target); string(data) != "secret\n" {
		t.Errorf("the target changed: %q", data)
	}
}

func TestScriptPath(t *testing.T) {
	for _, tc := range []struct {
		run  HookArgv
		want string
		ok   bool
	}{
		{HookArgv{"{locked:tools/b.sh}"}, "tools/b.sh", true},
		{HookArgv{"{locked:tools/b.sh}", "fixed"}, "tools/b.sh", true},
		{HookArgv{"bash", "{locked:tools/b.sh}"}, "", false},
		{HookArgv{"x{locked:tools/b.sh}"}, "", false},
		{HookArgv{"/bin/ls"}, "", false},
		{nil, "", false},
	} {
		got, ok := (&Action{Run: tc.run}).ScriptPath()
		if got != tc.want || ok != tc.ok {
			t.Errorf("%v: got %q %v, want %q %v", tc.run, got, ok, tc.want, tc.ok)
		}
	}
}

func TestIsShellScript(t *testing.T) {
	for script, want := range map[string]bool{
		"#!/bin/bash\n":             true,
		"#!/bin/sh\n":               true,
		"#!/bin/dash -e\n":          true,
		"#!/bin/zsh\n":              true,
		"#!/usr/bin/env bash\n":     true,
		"#!/usr/bin/env -S bash -e": true,
		"#!/usr/bin/python3\n":      false,
		"#!/usr/bin/env python3\n":  false,
		"echo hi\n":                 false,
		"":                          false,
	} {
		if got := IsShellScript([]byte(script)); got != want {
			t.Errorf("%q: got %v", script, got)
		}
	}
}

func TestCheckForwardLine(t *testing.T) {
	line := ForwardLine("build")
	for _, tc := range []struct {
		name, script string
		missing      bool
		want         string // "" means valid
	}{
		{"right after the shebang", "#!/bin/bash\n" + line + "\necho hi\n", false, ""},
		{"comments above", "#!/bin/bash\n# SPDX\n\n# Builds a thing.\n" + line + "\n", false, ""},
		{"set options above", "#!/bin/bash\nset -euo pipefail\n" + line + "\n", false, ""},
		{"any code above", "#!/bin/sh\nIFS=x\nDIR=$(pwd)\nsource lib.sh\n" + line + "\n", false, ""},
		{"extra spaces, trailing comment", "#!/bin/sh\n[  -n  \"${PSHIELD:-}\"  ]  &&  exec  pshield  actions  run  build  \"$@\"  # forward\n", false, ""},
		{"crlf and trailing space", "#!/bin/sh\r\n" + line + "  \r\n", false, ""},
		{"no line", "#!/bin/sh\necho hi\n", true, "no forward line"},
		{"only comments", "#!/bin/sh\n# nothing\n", true, "no forward line"},
		{"commented out", "#!/bin/sh\n# " + line + "\necho hi\n", true, "no forward line"},
		{"indented, as in a function", "#!/bin/sh\nf() {\n  " + line + "\n}\n", true, "no forward line"},
		{"indented with a tab", "#!/bin/sh\nif true; then\n\t" + line + "\nfi\n", true, "no forward line"},
		{"wrong action", "#!/bin/sh\n" + ForwardLine("other") + "\n", false, `forwards to action "other"`},
		{"different command", "#!/bin/sh\n[ -n \"${PSHIELD:-}\" ] && exec evil actions run build \"$@\"\n", true, "no forward line"},
		{"not exec", "#!/bin/sh\n[ -n \"${PSHIELD:-}\" ] && pshield actions run build \"$@\"\n", true, "no forward line"},
		{"drops the arguments", "#!/bin/sh\n[ -n \"${PSHIELD:-}\" ] && exec pshield actions run build\n", true, "no forward line"},
		{"appended command", "#!/bin/sh\n" + line + " ; touch x\n", true, "no forward line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckForwardLine([]byte(tc.script), []string{"build"})
			if tc.want == "" {
				if err != nil {
					t.Errorf("err = %v", err)
				}
				return
			}
			var fe *ForwardError
			if !errors.As(err, &fe) || !strings.Contains(fe.Reason, tc.want) || fe.Missing != tc.missing {
				t.Errorf("err = %+v, want Missing=%v and %q", err, tc.missing, tc.want)
			}
		})
	}
}

// The right line counts even if a line for another action comes first.
func TestCheckForwardLine_RightLineAfterAWrongOne(t *testing.T) {
	script := "#!/bin/sh\n" + ForwardLine("other") + "\n" + ForwardLine("build") + "\n"
	if err := CheckForwardLine([]byte(script), []string{"build"}); err != nil {
		t.Error(err)
	}
}

// One script can back several actions; its line may name any of them.
func TestCheckForwardLine_SharedScript(t *testing.T) {
	if err := CheckForwardLine([]byte("#!/bin/sh\n"+ForwardLine("a")+"\n"), []string{"a", "b"}); err != nil {
		t.Error(err)
	}
}

func TestInsertForwardLine(t *testing.T) {
	block := forwardComment + "\n" + ForwardLine("build") + "\n\n"
	for _, tc := range []struct{ name, in, want string }{
		{"after the shebang", "#!/bin/bash\necho hi\n", "#!/bin/bash\n" + block + "echo hi\n"},
		{"after comments, above set", "#!/bin/bash\n# SPDX\n\nset -euo pipefail\ncase x in\n", "#!/bin/bash\n# SPDX\n\n" + block + "set -euo pipefail\ncase x in\n"},
		{"only a shebang, no newline", "#!/bin/sh", "#!/bin/sh\n" + forwardComment + "\n" + ForwardLine("build") + "\n"},
		{"only comments", "#!/bin/sh\n# a\n\n", "#!/bin/sh\n# a\n" + forwardComment + "\n" + ForwardLine("build") + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := InsertForwardLine([]byte(tc.in), "build")
			if string(got) != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tc.want)
			}
			if err := CheckForwardLine(got, []string{"build"}); err != nil {
				t.Errorf("the result does not pass the check: %v", err)
			}
		})
	}
}

func TestCheckActionForward(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := loadActionConfig(t, root, `actions:
  sh:
    run: ["{locked:tools/a.sh}"]
  py:
    run: ["{locked:tools/b.py}"]
  plain:
    run: [/bin/true]
`)
	writeFile(t, filepath.Join(root, "tools/a.sh"), "#!/bin/sh\necho hi\n", 0o755)
	writeFile(t, filepath.Join(root, "tools/b.py"), "#!/usr/bin/python3\n", 0o755)
	var fe *ForwardError
	if err := cfg.CheckActionForward(root, "sh"); !errors.As(err, &fe) || !fe.Missing || !strings.HasPrefix(fe.Reason, "tools/a.sh: ") {
		t.Errorf("no line: %v", err)
	}
	writeFile(t, filepath.Join(root, "tools/a.sh"), "#!/bin/sh\n"+ForwardLine("sh")+"\n", 0o755)
	if err := cfg.CheckActionForward(root, "sh"); err != nil {
		t.Error(err)
	}
	if err := cfg.CheckActionForward(root, "py"); err != nil {
		t.Errorf("a Python script needs no line: %v", err)
	}
	if err := cfg.CheckActionForward(root, "plain"); err != nil {
		t.Errorf("no script, no line: %v", err)
	}
	os.Remove(filepath.Join(root, "tools/a.sh")) //nolint:errcheck
	if err := cfg.CheckActionForward(root, "sh"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("deleted script: %v", err)
	}
}
