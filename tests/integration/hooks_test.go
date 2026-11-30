// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package integration_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A commands: rule's hooks through the real launcher and sandbox: refused
// (and logged) until approved, then pre hook, sandboxed tool, post hook. The
// post hook reads the locked file's pre-run copy although the sandboxed tool
// rewrote the file, the HOOK records reach pshield-service's log, and the
// rewrite refuses the next launch of the hooked command.
func TestWorkspace_CommandRuleHooks(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	data := filepath.Join(wsRoot, "data.txt")
	if err := os.WriteFile(data, []byte("orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withWorkspace(t, e, wsRoot, `commands:
  - match: "probe fs **"
    hooks:
      lock: [data.txt]
      pre:
        - run: [/bin/sh, -c, "echo pre $PSHIELD_TOOL >> hooks.log"]
      post:
        - run: [/bin/sh, -c, "cat {locked:data.txt} >> hooks.log; echo post $PSHIELD_EXIT_CODE >> hooks.log"]
`)
	hooksLog := filepath.Join(wsRoot, "hooks.log")
	probe := []string{"fs", "write", data, "ok"}

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, probe...)
	if err == nil || !strings.Contains(out, "may not run") || !strings.Contains(out, "workspace hooks allow") {
		t.Fatalf("unapproved hooks: err=%v\n%s", err, out)
	}
	if _, err := os.Stat(hooksLog); err == nil {
		t.Fatal("an unapproved hook ran")
	}
	e.waitLogLine(t, "HOOK tool=probe", "detail=not_approved")

	if out, err := e.runWrap(t, runOpts{}, "--config-dir", e.configDir, "workspace", "hooks", "allow", "--yes", wsRoot); err != nil {
		t.Fatalf("hooks allow: %v\n%s", err, out)
	}
	if out, err := e.runProbe(t, runOpts{cwd: wsRoot}, probe...); err != nil {
		t.Fatalf("approved run: %v\n%s", err, out)
	}
	got, err := os.ReadFile(hooksLog)
	if err != nil {
		t.Fatal(err)
	}
	if want := "pre probe\norig\npost 0\n"; string(got) != want {
		t.Errorf("hooks.log = %q, want %q (the post hook must read the pre-run copy)", got, want)
	}
	if now, _ := os.ReadFile(data); string(now) == "orig\n" {
		t.Fatal("the sandboxed probe did not rewrite data.txt")
	}
	e.waitLogLine(t, "HOOK tool=probe", "phase=pre", "exit=0")
	e.waitLogLine(t, "HOOK tool=probe", "phase=post", "exit=0")
	if entries, _ := os.ReadDir(filepath.Join(e.xdgDir, "pshield", "hooks")); len(entries) != 0 {
		t.Errorf("hook snapshot left behind: %v", entries)
	}

	out, err = e.runProbe(t, runOpts{cwd: wsRoot}, probe...)
	if err == nil || !strings.Contains(out, "data.txt has changed") {
		t.Errorf("after the sandbox rewrote a locked file: err=%v\n%s", err, out)
	}
}

// condaBlock is the rc block pshield generates from the vendor conda profile.
func condaBlock(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(moduleRoot(), "config")
	e := &env{xdgDir: t.TempDir()}
	out, err := e.runWrap(t, runOpts{}, "hook", "install", "--config-dir", dir, "--share-dir", dir, "conda")
	if err != nil {
		t.Fatalf("hook install: %v\n%s", err, out)
	}
	return out
}

// condaShell runs script in bash with the vendor block in $BLOCK and a stand-in
// pshield on PATH. Stand-ins for what conda.sh defines are in $FAKE: like the
// real conda(), it dispatches activate and refreshes after an install, and
// __conda_activate exports CONDA_EXE as the real one's output does.
func condaShell(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("pshield", "#!/bin/sh\necho \"SANDBOXED $*\"\nexit ${FAKE_RC:-0}\n", 0o755)
	write("conda", "#!/bin/sh\necho \"REAL-BINARY $*\"\n", 0o755)
	fake := write("fake.sh", `__conda_activate() {
  echo "SHELL $*"
  export CONDA_EXE=/real/conda
}
conda() {
  case "${1:-}" in
    activate | deactivate) __conda_activate "$@" ;;
    *) echo "UNWRAPPED $*" ;;
  esac
}
`, 0o644)
	block := write("block.sh", condaBlock(t), 0o644)
	cmd := exec.Command("bash", "--noprofile", "--norc", "-c", script)
	cmd.Env = append(os.Environ(), "BLOCK="+block, "FAKE="+fake, "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

const condaPrompt = `for c in "${PROMPT_COMMAND[@]}"; do eval "$c"; done; `

func TestCondaProfile_FunctionMethod(t *testing.T) {
	block := condaBlock(t)
	if strings.Contains(block, "export CONDA_EXE") {
		t.Errorf("the profile must not take over CONDA_EXE:\n%s", block)
	}
	if !strings.Contains(block, "_pshield_wrap_conda") {
		t.Errorf("no wrapper:\n%s", block)
	}
}

// Everything except activate and deactivate stays sandboxed, however the rc
// file is ordered and whatever activate did to CONDA_EXE.
func TestSec_CondaStaysSandboxedAfterActivate(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"init before the block", `. "$FAKE"; . "$BLOCK"; conda activate base; conda list`},
		{"init after the block, then a prompt", `. "$BLOCK"; . "$FAKE"; ` + condaPrompt + `conda activate base; conda list`},
		{"init sourced again, then a prompt", `. "$FAKE"; . "$BLOCK"; . "$FAKE"; ` + condaPrompt + `conda activate base; conda list`},
		{"block sourced twice", `. "$FAKE"; . "$BLOCK"; . "$BLOCK"; conda activate base; conda list`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := condaShell(t, tc.script)
			if want := "SHELL activate base\nSANDBOXED run conda list"; got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestCondaProfile_Behaviour(t *testing.T) {
	for _, tc := range []struct{ name, script, want string }{
		{"a new subcommand is sandboxed", `. "$FAKE"; . "$BLOCK"; conda brand-new x`, "SANDBOXED run conda brand-new x"},
		{"deactivate stays in the shell", `. "$FAKE"; . "$BLOCK"; conda deactivate`, "SHELL deactivate"},
		{"install refreshes the environment", `. "$FAKE"; . "$BLOCK"; conda install x`, "SANDBOXED run conda install x\nSHELL reactivate"},
		{"a failed install does not", `. "$FAKE"; . "$BLOCK"; FAKE_RC=7 conda install x; echo "rc=$?"`, "SANDBOXED run conda install x\nrc=7"},
		{"exit code of other commands", `. "$FAKE"; . "$BLOCK"; FAKE_RC=5 conda list; echo "rc=$?"`, "SANDBOXED run conda list\nrc=5"},
		{"command reaches the real binary", `. "$FAKE"; . "$BLOCK"; command conda list`, "REAL-BINARY list"},
		{"without conda init, still sandboxed", `. "$BLOCK"; conda list`, "SANDBOXED run conda list"},
		{"without conda init, activate reaches conda", `. "$BLOCK"; conda activate x`, "REAL-BINARY activate x"},
		{"registered once in a string", `. "$FAKE"; . "$BLOCK"; . "$BLOCK"; echo "$PROMPT_COMMAND"`, "_pshield_wrap_conda;"},
		{"registered once in an array", `PROMPT_COMMAND=(mine); . "$FAKE"; . "$BLOCK"; . "$BLOCK"; echo "${PROMPT_COMMAND[*]}"`, "_pshield_wrap_conda mine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := condaShell(t, tc.script); got != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}
