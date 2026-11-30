// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
	"github.com/zentic-software/pshield/internal/workspace"
)

// hooksResponsibility is printed by every "hooks allow": what approval
// covers and what it cannot.
const hooksResponsibility = `Hooks run unsandboxed on the host, as you. Approval covers each rule's
definition and its locked files, which are checked whenever the command
launches. A hook that reads a locked file by its original path, rather than
through {locked:PATH}, can see a later change, and anything else a hook
executes or reads that a sandbox can write is not covered.`

// runWorkspaceHooks handles "pshield workspace hooks allow|list [--yes] [path]"
// for the registered workspace enclosing path (default $PWD). allow needs
// root (it writes /etc/pshield/config.yaml); list does not.
func runWorkspaceHooks(configDir string, args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: pshield workspace hooks allow [--yes] [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace hooks list [path]")
		return 1
	}
	if len(args) == 0 {
		return usage()
	}
	verb := args[0]
	yes := false
	var positional []string
	for _, a := range args[1:] {
		switch {
		case a == "--yes" || a == "-y":
			yes = true
		case strings.HasPrefix(a, "-"):
			return usage()
		default:
			positional = append(positional, a)
		}
	}
	if verb != "allow" && verb != "list" {
		fmt.Fprintf(os.Stderr, "pshield workspace hooks: unknown verb %q (expected allow or list)\n", verb)
		return 1
	}
	prefix := "pshield workspace hooks " + verb + ": "

	path, err := resolveWorkspaceArg(positional)
	if err != nil {
		fmt.Fprintln(os.Stderr, prefix+err.Error())
		return 1
	}
	defaults, err := policy.LoadDefaults(configDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, prefix+err.Error())
		return 1
	}
	root := workspace.FindRoot(path, defaults.Workspaces)
	if root == "" {
		fmt.Fprintf(os.Stderr, "%s%s is not inside a registered workspace\n", prefix, path)
		fmt.Fprintln(os.Stderr, "  register the project root first with: sudo pshield workspace add [path]")
		return 1
	}
	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, prefix+err.Error())
		return 1
	}
	var rules []*workspace.CommandRule
	for i := range cfg.Commands {
		if cfg.Commands[i].HasHooks() {
			rules = append(rules, &cfg.Commands[i])
		}
	}

	if verb == "list" {
		fmt.Printf("workspace: %s\n", root)
		if !defaults.HooksEnabled() {
			fmt.Println("(workspace hooks are disabled: workspace_hooks: false in config.yaml)")
		}
		if len(rules) == 0 {
			fmt.Println("(no commands rules with hooks)")
			return 0
		}
		for _, r := range rules {
			status := "approved"
			if _, err := r.CheckHooks(root, defaults.HooksApproved[root]); err != nil {
				status = "NOT APPROVED: " + err.Error()
			}
			fmt.Printf("- match: %s (%s)\n  %s\n", sanitizeLine(strings.Join(r.Match, ", ")), r.File(), sanitizeLine(status))
		}
		return 0
	}

	approvals := make([]policy.HookApproval, 0, len(rules))
	for _, r := range rules {
		files, err := r.ReadLocks(root)
		if err != nil {
			var lf *workspace.LockedFileError
			if errors.As(err, &lf) {
				fmt.Fprintf(os.Stderr, "%scommands rule %q (%s): locked file %v\n", prefix, strings.Join(r.Match, ", "), r.File(), lf)
				return 1
			}
			fmt.Fprintln(os.Stderr, prefix+err.Error())
			return 1
		}
		describeHookRule(os.Stdout, root, r, files)
		approvals = append(approvals, r.Approval(files))
	}
	if len(rules) == 0 {
		fmt.Printf("pshield: %s has no commands rules with hooks\n", root)
	} else {
		fmt.Println(hooksResponsibility)
		if !yes {
			if !stdinIsTerminal() {
				fmt.Fprintln(os.Stderr, prefix+"refusing to approve without a terminal; review the above and pass --yes")
				return 1
			}
			fmt.Print("Approve these hooks? [y/N] ")
			if !confirm(os.Stdin) {
				fmt.Println("pshield: nothing approved")
				return 1
			}
		}
	}
	if err := pwd.SetHookApprovals(configDir, root, approvals); err != nil {
		fmt.Fprintln(os.Stderr, prefix+err.Error())
		return 1
	}
	if len(rules) > 0 {
		fmt.Printf("pshield: approved the hooks of %d commands rule(s) in %s/config.yaml\n", len(rules), configDir)
	}
	if !defaults.HooksEnabled() {
		fmt.Println("pshield: note: workspace hooks are disabled (workspace_hooks: false), so they still do not run")
	}
	return 0
}

// describeHookRule prints what approving a rule's hooks means: where the rule
// is, what it matches, each hook as it will run, and every locked file with
// its hash. Text from the config passes through sanitizeLine.
func describeHookRule(w io.Writer, root string, r *workspace.CommandRule, files []*workspace.LockedFile) {
	fmt.Fprintf(w, "commands rule in %s\n", r.File())
	fmt.Fprintf(w, "  match: %s\n", sanitizeLine(strings.Join(r.Match, ", ")))
	for _, phase := range []struct {
		name  string
		hooks []workspace.Hook
	}{{"pre", r.Hooks.Pre}, {"post", r.Hooks.Post}} {
		for _, h := range phase.hooks {
			fmt.Fprintf(w, "  %s: %s\n", phase.name, sanitizeLine(quoteArgv(h.Run)))
			argv0 := workspace.ExpandHookArg(h.Run[0], root, "<snapshot>")
			if bin, err := workspace.LookHookBinary(argv0); err != nil {
				fmt.Fprintf(w, "    warning: %s\n", sanitizeLine(err.Error()))
			} else if bin != argv0 {
				fmt.Fprintf(w, "    runs: %s\n", bin)
			}
			if h.Cwd != "" {
				fmt.Fprintf(w, "    cwd: %s\n", sanitizeLine(h.Cwd))
			}
			keys := make([]string, 0, len(h.Env))
			for k := range h.Env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "    env: %s=%s\n", k, sanitizeLine(h.Env[k]))
			}
			fmt.Fprintf(w, "    timeout: %s\n", h.TimeoutDuration())
		}
	}
	for _, f := range files {
		fmt.Fprintf(w, "  locked: %s (%d bytes, %s)\n", sanitizeLine(f.Path), len(f.Data), f.Sum())
	}
}

// quoteArgv joins an argv for display, quoting arguments that would not read
// back as one word.
func quoteArgv(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\n\"'\\$`;&|<>()*?[]#~") {
			out[i] = fmt.Sprintf("%q", a)
		} else {
			out[i] = a
		}
	}
	return strings.Join(out, " ")
}

// confirm reads one line and reports whether it is y or yes.
func confirm(r io.Reader) bool {
	line, _ := bufio.NewReader(r).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// stdinIsTerminal reports whether fd 0 is a terminal.
func stdinIsTerminal() bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}
