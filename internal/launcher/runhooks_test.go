// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/workspace"
)

func readOut(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

func TestRunHook_EnvCwdAndExitCode(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "out")
	hr := &hookRun{root: root, tool: "make", rule: "make www-preview", runID: "1a2b3c4d", snapshot: "/snap", quiet: true}
	h := &workspace.Hook{
		Run: workspace.HookArgv{"/bin/sh", "-c", `echo "$PSHIELD_HOOK $PSHIELD_TOOL $PSHIELD_RULE $PSHIELD_RUN $PSHIELD_EXIT_CODE $A $(pwd) $1" > ` + out + `; exit 3`, "sh", "{locked:compose.yaml}"},
		Env: map[string]string{"A": "{project_root}/a"},
	}
	toolExit := 42
	code, interrupted := hr.runHook("post", h, &toolExit)
	if code != 3 || interrupted {
		t.Fatalf("code=%d interrupted=%v, want 3 false", code, interrupted)
	}
	want := "post make make www-preview 1a2b3c4d 42 " + root + "/a " + root + " /snap/compose.yaml"
	if got := readOut(t, out); got != want {
		t.Errorf("hook saw %q, want %q", got, want)
	}
	for _, kv := range hr.env("pre", h, nil) {
		if strings.HasPrefix(kv, "PSHIELD_EXIT_CODE=") {
			t.Error("a pre hook got PSHIELD_EXIT_CODE")
		}
	}
}

func TestRunHook_Timeout(t *testing.T) {
	hr := &hookRun{root: t.TempDir(), tool: "make", quiet: true}
	h := &workspace.Hook{Run: workspace.HookArgv{"/bin/sh", "-c", "sleep 30 & wait"}, Timeout: "1s"}
	began := time.Now()
	code, _ := hr.runHook("pre", h, nil)
	if code != 137 {
		t.Errorf("code = %d, want 137", code)
	}
	if d := time.Since(began); d > 10*time.Second {
		t.Errorf("took %s: the hook's children kept it alive", d)
	}
}

func TestRunHook_NotInSystemPath(t *testing.T) {
	hr := &hookRun{root: t.TempDir(), tool: "make", quiet: true}
	if code, _ := hr.runHook("pre", &workspace.Hook{Run: workspace.HookArgv{"pshield-no-such-tool"}}, nil); code != 127 {
		t.Errorf("code = %d, want 127", code)
	}
}

func TestRunPreHooks_StopAtFirstFailure(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "second")
	hr := &hookRun{root: root, tool: "make", quiet: true}
	code, ok := hr.runPreHooks([]workspace.Hook{
		{Run: workspace.HookArgv{"/bin/sh", "-c", "exit 2"}},
		{Run: workspace.HookArgv{"/bin/sh", "-c", "touch " + marker}},
	})
	if ok || code != 2 {
		t.Errorf("code=%d ok=%v, want 2 false", code, ok)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the second pre hook ran after the first failed")
	}
}

func TestRunPostHooks_RunAllDespiteFailure(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "second")
	hr := &hookRun{root: root, tool: "make", quiet: true}
	hr.runPostHooks([]workspace.Hook{
		{Run: workspace.HookArgv{"/bin/sh", "-c", "exit 2"}},
		{Run: workspace.HookArgv{"/bin/sh", "-c", "touch " + marker}},
	}, 0)
	if _, err := os.Stat(marker); err != nil {
		t.Error("a failing post hook stopped the next one")
	}
}

func TestWriteHookSnapshot(t *testing.T) {
	runtimeDir := t.TempDir()
	files := []*workspace.LockedFile{
		{Path: "compose.yaml", Data: []byte("services: {}\n")},
		{Path: "scripts/up.sh", Data: []byte("#!/bin/sh\n"), Exec: true},
	}
	dir, tree, err := writeHookSnapshot(runtimeDir, "run1", files)
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(runtimeDir, "pshield", "hooks", "run1") || tree != filepath.Join(dir, "tree") {
		t.Errorf("dir=%s tree=%s", dir, tree)
	}
	for _, c := range []struct {
		rel     string
		content string
		mode    os.FileMode
	}{{"compose.yaml", "services: {}\n", 0o400}, {"scripts/up.sh", "#!/bin/sh\n", 0o500}} {
		p := filepath.Join(tree, c.rel)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != c.mode {
			t.Errorf("%s: mode %o, want %o", c.rel, info.Mode().Perm(), c.mode)
		}
		if got := readOut(t, p); got != strings.TrimSpace(c.content) {
			t.Errorf("%s: %q", c.rel, got)
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("snapshot dir mode %o, want 700", info.Mode().Perm())
	}

	// Ours survives the stale sweep; a dead launcher's dir and nothing else
	// goes.
	stale := hookSnapshotDir(runtimeDir, "stale")
	unowned := hookSnapshotDir(runtimeDir, "unowned")
	for _, d := range []string{stale, unowned} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stale, hookOwnerFile), []byte("launcher 999999999 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeStaleHookSnapshots(runtimeDir)
	if _, err := os.Stat(dir); err != nil {
		t.Error("the sweep removed a live run's snapshot")
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("the sweep left a dead launcher's snapshot")
	}
	if _, err := os.Stat(unowned); err != nil {
		t.Error("the sweep removed a dir with no owner yet")
	}
}

func TestQuoteArgv(t *testing.T) {
	got := quoteArgv([]string{"docker", "compose", "-f", "{locked:compose.yaml}", "a b", ""})
	want := `docker compose -f {locked:compose.yaml} "a b" ""`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestRunSandbox_Hooks drives runSandbox through a subcommand_bypass profile
// (no bwrap needed): unapproved hooks refuse the launch, approved ones run
// around the tool, post hooks read the locked file's pre-run copy even after
// the tool rewrote it, and the rewrite then refuses the next launch.
func TestRunSandbox_Hooks(t *testing.T) {
	configDir, root := t.TempDir(), t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	writeTestFile(t, filepath.Join(configDir, "config.yaml"), "workspaces: ["+root+"]\n")
	writeTestFile(t, filepath.Join(configDir, "sh.yaml"), "subcommand_bypass: ['^-c']\n")
	writeTestFile(t, filepath.Join(root, "data.txt"), "orig\n")
	writeTestFile(t, filepath.Join(root, workspace.ConfigPath), `commands:
  - match: "sh -c *"
    hooks:
      pre:
        - run: [/bin/sh, -c, "cat {locked:data.txt} | sed 's/^/pre /' >> log"]
      post:
        - run: [/bin/sh, -c, "cat {locked:data.txt} >> log; echo post $PSHIELD_EXIT_CODE >> log"]
`)
	chdir(t, root)
	d := Defaults{ConfigDir: configDir, ShareDir: t.TempDir()}
	tool := []string{"-c", "echo tool >> log; echo changed > data.txt; exit 5"}
	logPath := filepath.Join(root, "log")

	if rc := runSandbox("sh", d, true, tool); rc != 1 {
		t.Fatalf("unapproved: rc = %d, want 1", rc)
	}
	if _, err := os.Stat(logPath); err == nil {
		t.Fatal("unapproved hooks or the tool ran")
	}

	if rc := runWorkspaceHooks(configDir, []string{"allow", "--yes", root}); rc != 0 {
		t.Fatalf("hooks allow: rc = %d", rc)
	}
	if rc := runSandbox("sh", d, true, tool); rc != 5 {
		t.Fatalf("approved: rc = %d, want the tool's 5", rc)
	}
	if got, want := readOut(t, logPath), "pre orig\ntool\norig\npost 5"; got != want {
		t.Errorf("log:\n%s\nwant:\n%s", got, want)
	}
	if entries, _ := os.ReadDir(filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "pshield", "hooks")); len(entries) != 0 {
		t.Errorf("snapshot left behind: %v", entries)
	}

	// The tool changed data.txt, so the hooked command no longer launches.
	// (A command no hooked rule matches is not tried here: without post
	// hooks a bypass execs, which would replace the test process.)
	if rc := runSandbox("sh", d, true, tool); rc != 1 {
		t.Errorf("after the locked file changed: rc = %d, want 1", rc)
	}
}

func writeTestFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
