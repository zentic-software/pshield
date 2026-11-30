// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// actionPolicy lets the probe run a shell script from the workspace.
func actionPolicy(wsRoot string) string {
	return fmt.Sprintf(`filesystem:
  ro:
    - %s
    - /bin
    - /usr
    - /lib
    - /lib64
  rw:
    - %s
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
}

// actionWorkspace writes a script that records its run in outside, a directory
// no sandbox can write, so a file there proves it ran on the host.
func actionWorkspace(t *testing.T, e *env, wsRoot, outside, extra string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(wsRoot, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(wsRoot, "tools", "act.sh")
	body := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s/args\ncat > %s/stdin\necho \"[$CALLER_VAR][$PSHIELD][$PSHIELD_ACTION]\" > %s/env\necho output from the host\nexit 7\n", outside, outside, outside)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`actions:
  act:
    run: ["{locked:tools/act.sh}"]
%scommands:
  - match: "probe exec **"
    append:
      actions: [act]
`, extra))
	return script
}

func allowActions(t *testing.T, e *env, wsRoot string) {
	t.Helper()
	if out, err := e.runWrap(t, runOpts{}, "--config-dir", e.configDir, "workspace", "actions", "allow", "--yes", wsRoot); err != nil {
		t.Fatalf("actions allow: %v\n%s", err, out)
	}
}

func readOutside(t *testing.T, outside, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outside, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The whole path: refused until approved, and approval adds the forward line
// to the script. The script at its usual path then forwards from inside the
// sandbox and the approved copy runs on the host, with the arguments and
// stdin but not the caller's environment, and the record reaches
// pshield-service's log.
func TestWorkspace_ActionRunsOnHost(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	script := actionWorkspace(t, e, wsRoot, outside, "")
	call := []string{"exec", "/bin/sh", "-c", "echo piped | CALLER_VAR=leaked BASH_ENV=/nonexistent " + script + " 'two words' --flag"}

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, call...)
	if err == nil || !strings.Contains(out, "may not run") || !strings.Contains(out, "workspace actions allow") {
		t.Fatalf("unapproved action: err=%v\n%s", err, out)
	}
	e.waitLogLine(t, "ACTION tool=probe", "detail=not_approved")

	allowActions(t, e, wsRoot)
	if data, _ := os.ReadFile(script); !strings.Contains(string(data), `exec pshield actions run act "$@"`) {
		t.Fatalf("approval did not add the line:\n%s", data)
	}
	out, err = e.runProbe(t, runOpts{cwd: wsRoot}, call...)
	if err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Fatalf("want the script's exit code 7: err=%v\n%s", err, out)
	}
	if !strings.Contains(out, "output from the host") {
		t.Errorf("output did not reach the caller:\n%s", out)
	}
	if got, want := readOutside(t, outside, "args"), "two words\n--flag\n"; got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
	if got, want := readOutside(t, outside, "stdin"), "piped\n"; got != want {
		t.Errorf("stdin = %q, want %q", got, want)
	}
	if got, want := readOutside(t, outside, "env"), "[][][act]\n"; got != want {
		t.Errorf("env = %q, want %q (the caller's environment must not cross)", got, want)
	}
	e.waitLogLine(t, "ACTION tool=probe", "action=act", "exit=7")
}

func TestWorkspace_ActionPassCallerEnv(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	script := actionWorkspace(t, e, wsRoot, outside, "    pass_caller_env: true\n")
	allowActions(t, e, wsRoot)
	e.runProbe(t, runOpts{cwd: wsRoot}, "exec", "/bin/sh", "-c", "CALLER_VAR=sent "+script+" </dev/null") //nolint:errcheck // exits 7
	if got, want := readOutside(t, outside, "env"), "[sent][][act]\n"; got != want {
		t.Errorf("env = %q, want %q", got, want)
	}
}

// A sandbox may edit the script, and PSHIELD= runs the edit in the sandbox,
// but only the approved copy ever runs on the host.
func TestSec_ActionEditsNeverReachTheHost(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	script := actionWorkspace(t, e, wsRoot, outside, "")
	allowActions(t, e, wsRoot)
	edit := fmt.Sprintf(`printf '#!/bin/sh\n[ -n "${PSHIELD:-}" ] && exec pshield actions run act "$@"\necho EDITED-RAN\ntouch %s/pwned\n' > %s`, outside, script)
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "exec", "/bin/sh", "-c", edit+" && "+script+" </dev/null; echo CALLED; PSHIELD= "+script+" </dev/null")
	if err != nil && !strings.Contains(err.Error(), "exit status") {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "has edits that are not approved") || !strings.Contains(out, "output from the host") {
		t.Errorf("the approved copy with a warning should have run:\n%s", out)
	}
	if !strings.Contains(out, "EDITED-RAN") {
		t.Errorf("PSHIELD= should run the edit in the sandbox:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(outside, "pwned")); err == nil {
		t.Error("an edited script ran on the host")
	}
	// An edit that keeps the line does not stop the next launch.
	if out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "exec", "/bin/true"); err != nil {
		t.Errorf("launch after an edit: %v\n%s", err, out)
	}
}

// A script that has lost the line refuses the launch.
func TestWorkspace_ActionMissingLineRefused(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	script := actionWorkspace(t, e, wsRoot, outside, "")
	allowActions(t, e, wsRoot)
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho no line\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "exec", "/bin/true")
	if err == nil || !strings.Contains(out, "no forward line") {
		t.Errorf("err=%v\n%s", err, out)
	}
	e.waitLogLine(t, "ACTION tool=probe", "detail=no_forward_line")
}

// A sandbox can reach neither the approved copies nor pshield's runtime dir.
func TestSec_ActionStoreOutOfReach(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	actionWorkspace(t, e, wsRoot, outside, "")
	allowActions(t, e, wsRoot)
	store := filepath.Join(e.configDir, "actions")
	if _, err := os.Stat(store); err != nil {
		t.Fatal(err)
	}
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "exec", "/bin/sh", "-c",
		fmt.Sprintf("echo evil > %s/x && echo WROTE; ls %s 2>&1; ls %s/pshield 2>&1; echo DONE", store, store, e.xdgDir))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "WROTE") {
		t.Errorf("the sandbox wrote to the store:\n%s", out)
	}
	if strings.Contains(out, "tokens") {
		t.Errorf("the sandbox can see pshield's runtime dir:\n%s", out)
	}
}

// A command without the grant has no socket, whatever it tries.
func TestSec_ActionNoSocketWithoutGrant(t *testing.T) {
	wsRoot, outside := t.TempDir(), t.TempDir()
	e := newEnv(t, "probe", actionPolicy(wsRoot), systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	actionWorkspace(t, e, wsRoot, outside, "")
	allowActions(t, e, wsRoot)
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "stat", "/run/pshield/actions/action.sock")
	if err == nil {
		t.Errorf("a command without the grant has the socket:\n%s", out)
	}
}
