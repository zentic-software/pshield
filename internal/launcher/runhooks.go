// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/banner"
	"github.com/zentic-software/pshield/internal/debuglog"
	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/workspace"
)

// hookRun is what a command rule's hooks need to know about the run.
type hookRun struct {
	root     string // workspace root
	tool     string
	rule     string // the commands[].match pattern that selected the rule
	runID    string // sandbox.LogRunID, never the token
	snapshot string // root of the locked files' copies ({locked:PATH})
	quiet    bool
	log      *debuglog.Client // nil without log.sock
}

// checkHooks decides whether the matched rule's hooks may run and returns
// its locked files as checked. On refusal it prints why and what to do.
func checkHooks(defaults *policy.DefaultsConfig, rule *workspace.CommandRule, root, pattern string, log *debuglog.Client, tool string) ([]*workspace.LockedFile, bool) {
	refuse := func(detail, reason, hint string) ([]*workspace.LockedFile, bool) {
		fmt.Fprintf(os.Stderr, "pshield: hooks of commands rule %q (%s) may not run, so %s was not started:\n", pattern, rule.File(), tool)
		fmt.Fprintf(os.Stderr, "  %s\n", reason)
		if hint != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", hint)
		}
		if log != nil {
			log.HookRefused(tool, pattern, detail, reason)
		}
		return nil, false
	}
	if !defaults.HooksEnabled() {
		return refuse("disabled", "workspace hooks are disabled (workspace_hooks: false in config.yaml)", "")
	}
	files, err := rule.CheckHooks(root, defaults.HooksApproved[root])
	if err != nil {
		var he *workspace.HookError
		if errors.As(err, &he) {
			return refuse("not_approved", he.Reason, he.Hint)
		}
		return refuse("not_approved", err.Error(), "")
	}
	return files, true
}

// hookSnapshotDir is where a run's locked files are copied: under pshield's
// runtime dir, which no sandbox may mount (sandbox.CheckMountRuntimeDir), and
// outside files/, which the run's own cleanup and the service's reaper
// remove before the post hooks run.
func hookSnapshotDir(runtimeDir, runID string) string {
	return filepath.Join(runtimeDir, "pshield", "hooks", runID)
}

// hookOwnerFile names the launcher that owns a snapshot dir, so a later run
// can remove the dirs of a SIGKILLed pshield (removeStaleHookSnapshots).
const hookOwnerFile = "owner"

// writeHookSnapshot copies the checked bytes of the locked files into a new
// snapshot dir, at their paths relative to the workspace root, read-only (an
// executable keeps its execute bit). It returns the dir and the root of the
// copies.
func writeHookSnapshot(runtimeDir, runID string, files []*workspace.LockedFile) (dir, tree string, err error) {
	dir = hookSnapshotDir(runtimeDir, runID)
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return "", "", err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", "", err
	}
	self, err := sandbox.SelfProcID()
	if err != nil {
		os.RemoveAll(dir) //nolint:errcheck
		return "", "", err
	}
	if err := os.WriteFile(filepath.Join(dir, hookOwnerFile), []byte(fmt.Sprintf("launcher %d %d\n", self.PID, self.Start)), 0o600); err != nil {
		os.RemoveAll(dir) //nolint:errcheck
		return "", "", err
	}
	tree = filepath.Join(dir, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		os.RemoveAll(dir) //nolint:errcheck
		return "", "", err
	}
	for _, f := range files {
		dst := filepath.Join(tree, f.Path)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			os.RemoveAll(dir) //nolint:errcheck
			return "", "", err
		}
		mode := os.FileMode(0o400)
		if f.Exec {
			mode = 0o500
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
		if err == nil {
			_, err = out.Write(f.Data)
			if cerr := out.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			os.RemoveAll(dir) //nolint:errcheck
			return "", "", err
		}
	}
	return dir, tree, nil
}

// removeStaleHookSnapshots removes snapshot dirs whose launcher is gone (a
// SIGKILLed pshield runs no defers). A dir without a readable owner is left
// alone: its launcher may be writing it right now.
func removeStaleHookSnapshots(runtimeDir string) {
	parent := filepath.Dir(hookSnapshotDir(runtimeDir, "x"))
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range entries {
		dir := filepath.Join(parent, e.Name())
		data, err := os.ReadFile(filepath.Join(dir, hookOwnerFile))
		if err != nil {
			continue
		}
		f := strings.Fields(string(data))
		if len(f) != 3 || f[0] != "launcher" {
			continue
		}
		pid, err1 := strconv.Atoi(f[1])
		start, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if !(sandbox.ProcID{PID: pid, Start: start}).Alive() {
			os.RemoveAll(dir) //nolint:errcheck
		}
	}
}

// runPreHooks runs the pre hooks in order. It returns false, with the exit
// code pshield should end with, if one fails or a stop signal arrives: the
// command is then not started.
func (hr *hookRun) runPreHooks(hooks []workspace.Hook) (int, bool) {
	for i := range hooks {
		code, interrupted := hr.runHook("pre", &hooks[i], nil)
		switch {
		case interrupted:
			fmt.Fprintf(os.Stderr, "pshield: interrupted during a pre hook; %s was not started\n", hr.tool)
			if code == 0 {
				code = 130
			}
			return code, false
		case code != 0:
			fmt.Fprintf(os.Stderr, "pshield: pre hook %q failed (exit code %d); %s was not started\n", strings.Join(hooks[i].Run, " "), code, hr.tool)
			return code, false
		}
	}
	return 0, true
}

// runPostHooks runs the post hooks in order. A failure is only reported (the
// run's exit code stays the tool's); a stop signal skips the rest.
func (hr *hookRun) runPostHooks(hooks []workspace.Hook, toolExit int) {
	for i := range hooks {
		code, interrupted := hr.runHook("post", &hooks[i], &toolExit)
		if code != 0 {
			fmt.Fprintf(os.Stderr, "pshield: warning: post hook %q failed (exit code %d)\n", strings.Join(hooks[i].Run, " "), code)
		}
		if interrupted {
			if i+1 < len(hooks) {
				fmt.Fprintln(os.Stderr, "pshield: interrupted; skipping the remaining post hooks")
			}
			return
		}
	}
}

// runHook runs one hook on the host and returns its exit code, and whether a
// stop signal arrived meanwhile. toolExit is the run's exit code, for post
// hooks.
//
// The hook stays in pshield's process group, so it can use the terminal
// (prompt for a password, say) and a terminal Ctrl-C reaches it directly.
// pshield catches the stop signals meanwhile and forwards the ones the
// terminal did not deliver (forwardSignal); at the hook's timeout it kills
// the hook and everything it started.
func (hr *hookRun) runHook(phase string, h *workspace.Hook, toolExit *int) (code int, interrupted bool) {
	argv := make([]string, len(h.Run))
	for i, a := range h.Run {
		argv[i] = workspace.ExpandHookArg(a, hr.root, hr.snapshot)
	}
	outcome := func(code int, detail string) string {
		if detail != "" {
			return fmt.Sprintf("exit=%d detail=%s", code, detail)
		}
		return fmt.Sprintf("exit=%d", code)
	}
	began := time.Now()
	bin, err := workspace.LookHookBinary(argv[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %s hook: %v\n", phase, err)
		if hr.log != nil {
			hr.log.HookRun(hr.tool, phase, hr.rule, outcome(127, "not_found"), 0, argv)
		}
		return 127, false
	}
	if !hr.quiet {
		banner.Info(phase + " hook: " + strings.Join(argv, " "))
	}

	cmd := exec.Command(bin)
	cmd.Args = argv
	cmd.Dir = hr.root
	if h.Cwd != "" {
		cmd.Dir = workspace.ExpandHookArg(h.Cwd, hr.root, hr.snapshot)
	}
	cmd.Env = hr.env(phase, h, toolExit)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: %s hook %q: %v\n", phase, strings.Join(argv, " "), err)
		if hr.log != nil {
			hr.log.HookRun(hr.tool, phase, hr.rule, outcome(126, "start_failed"), 0, argv)
		}
		return 126, false
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timeout := h.TimeoutDuration()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	pid := cmd.Process.Pid
	tree := func() []int { return append(sandbox.Descendants(pid, sandbox.ReadChildren), pid) }
	detail := ""
	for {
		select {
		case err := <-done:
			code = exitCode(err, detail == "timeout")
			if interrupted && detail == "" {
				detail = "interrupted"
			}
			if hr.log != nil {
				hr.log.HookRun(hr.tool, phase, hr.rule, outcome(code, detail), time.Since(began), argv)
			}
			return code, interrupted
		case sig := <-sigs:
			interrupted = true
			if forwardSignal(sig, inForeground()) {
				for _, p := range tree() {
					syscall.Kill(p, sig.(syscall.Signal)) //nolint:errcheck // it may have exited meanwhile
				}
			}
		case <-timer.C:
			fmt.Fprintf(os.Stderr, "pshield: %s hook %q is still running after %s; killing it\n", phase, strings.Join(argv, " "), timeout)
			detail = "timeout"
			for _, p := range tree() {
				syscall.Kill(p, syscall.SIGKILL) //nolint:errcheck
			}
		}
	}
}

// env is a hook's environment: the user's own, then what pshield tells it
// about the run (never the token), then the hook's env: values.
func (hr *hookRun) env(phase string, h *workspace.Hook, toolExit *int) []string {
	env := append(os.Environ(),
		"PSHIELD_HOOK="+phase,
		"PSHIELD_TOOL="+hr.tool,
		"PSHIELD_RULE="+hr.rule,
		"PSHIELD_PROJECT_ROOT="+hr.root,
		"PSHIELD_RUN="+hr.runID,
	)
	if toolExit != nil {
		env = append(env, "PSHIELD_EXIT_CODE="+strconv.Itoa(*toolExit))
	}
	keys := make([]string, 0, len(h.Env))
	for k := range h.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		// exec uses the last value of a duplicated key.
		env = append(env, k+"="+workspace.ExpandHookArg(h.Env[k], hr.root, hr.snapshot))
	}
	return env
}

// runBypassed runs a subcommand_bypass match as a child instead of exec'ing
// it, so the rule's post hooks can run after it. Stop signals are forwarded
// as in supervise; the exit code is the program's (128+N if it died of
// signal N).
func runBypassed(binary string, argv []string) int {
	cmd := exec.Command(binary)
	cmd.Args = argv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "pshield: exec %q: %v\n", binary, err)
		return 1
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case err := <-done:
			return exitCode(err, false)
		case sig := <-sigs:
			if forwardSignal(sig, inForeground()) {
				cmd.Process.Signal(sig) //nolint:errcheck
			}
		}
	}
}
