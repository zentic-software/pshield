// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
	"github.com/zentic-software/pshield/internal/workspace"
)

// actionsResponsibility is printed by every "actions allow": what approval
// covers and what it cannot.
const actionsResponsibility = `Actions run unsandboxed on the host, as you, whenever a sandboxed tool they
are granted to asks. Approval saves a root-owned copy of each action's locked
files, and that copy is what runs: later edits in the project tree have no
effect until approved again. Arguments and stdin come from the sandboxed tool,
so the script must validate them. Anything else it executes or reads that a
sandbox can write is not covered.`

// runWorkspaceActions handles "pshield workspace actions allow [--yes]
// [NAME...] [path]" and "list [path]" for the registered workspace enclosing
// path (default $PWD). allow approves the named actions, or all of them, and
// needs root (it writes /etc/pshield); list does not. A path is absolute, so
// it cannot be mistaken for a name.
func runWorkspaceActions(configDir string, args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: pshield workspace actions allow [--yes] [NAME...] [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace actions list [path]")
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
		fmt.Fprintf(os.Stderr, "pshield workspace actions: unknown verb %q (expected allow or list)\n", verb)
		return 1
	}
	prefix := "pshield workspace actions " + verb + ": "

	var requested []string
	if verb == "allow" {
		paths := positional[:0:0]
		for _, a := range positional {
			if strings.HasPrefix(a, "/") {
				paths = append(paths, a)
			} else {
				requested = append(requested, a)
			}
		}
		positional = paths
	}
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
	names := cfg.ActionNames()
	selected := names
	if len(requested) > 0 {
		selected = nil
		for _, name := range requested {
			if cfg.Actions[name] == nil {
				fmt.Fprintf(os.Stderr, "%sno action named %q (defined: %s)\n", prefix, sanitizeLine(name), strings.Join(names, ", "))
				return 1
			}
			selected = append(selected, name)
		}
	}

	if verb == "list" {
		fmt.Printf("workspace: %s\n", root)
		if !defaults.ActionsEnabled() {
			fmt.Println("(workspace actions are disabled: workspace_actions: false in config.yaml)")
		}
		if len(names) == 0 {
			fmt.Println("(no actions)")
			return 0
		}
		approved := defaults.ActionsApproved[root]
		for _, name := range names {
			status := "approved"
			if _, err := cfg.CheckAction(configDir, root, name, approved); err != nil {
				status = "NOT APPROVED: " + err.Error()
			} else {
				if edits := cfg.ActionEdits(root, name, approved); len(edits) > 0 {
					status = "approved, but edited since (the approved version runs): " + strings.Join(edits, ", ")
				}
				if err := cfg.CheckActionForward(root, name); err != nil {
					status = "WILL NOT LAUNCH: " + err.Error()
				}
			}
			fmt.Printf("- %s (%s)\n  granted to: %s\n  %s\n", name, cfg.Actions[name].File(), sanitizeLine(describeGrants(cfg.ActionGrants(name))), sanitizeLine(status))
		}
		return 0
	}

	// The forward line goes in first, so what is shown, hashed, and stored
	// are the bytes the file will hold.
	type plan struct {
		name  string
		files []*workspace.LockedFile
	}
	type insert struct{ old, content []byte }
	plans := make([]plan, 0, len(selected))
	inserts := map[string]*insert{}
	for _, name := range selected {
		files, err := cfg.ReadActionLocks(root, name)
		if err != nil {
			var lf *workspace.LockedFileError
			if errors.As(err, &lf) {
				fmt.Fprintf(os.Stderr, "%saction %q (%s): locked file %v\n", prefix, name, cfg.Actions[name].File(), lf)
				return 1
			}
			fmt.Fprintln(os.Stderr, prefix+err.Error())
			return 1
		}
		plans = append(plans, plan{name, files})
		rel, ok := cfg.Actions[name].ScriptPath()
		if !ok || inserts[rel] != nil {
			continue
		}
		for _, f := range files {
			if f.Path != rel || !workspace.IsShellScript(f.Data) {
				continue
			}
			var fe *workspace.ForwardError
			if err := workspace.CheckForwardLine(f.Data, cfg.ActionsUsing(rel)); errors.As(err, &fe) {
				if !fe.Missing {
					fmt.Fprintf(os.Stderr, "%saction %q: %s: %s\n", prefix, name, rel, sanitizeLine(fe.Reason))
					return 1
				}
				inserts[rel] = &insert{old: f.Data, content: workspace.InsertForwardLine(f.Data, name)}
			}
		}
	}

	approvals := make([]policy.HookApproval, 0, len(plans))
	for _, p := range plans {
		for _, f := range p.files {
			if ins := inserts[f.Path]; ins != nil {
				f.Data = ins.content
			}
		}
		describeAction(os.Stdout, root, cfg, p.name, p.files, previousActionFiles(configDir, root, cfg, p.name, defaults.ActionsApproved[root]))
		approvals = append(approvals, cfg.ActionApproval(p.name, p.files))
	}
	paths := make([]string, 0, len(inserts))
	for rel := range inserts {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		fmt.Printf("pshield will add this line to %s:\n  %s\n", sanitizeLine(rel), sanitizeLine(workspace.ForwardLine(forwardName(cfg, rel))))
	}
	if len(names) == 0 {
		fmt.Printf("pshield: %s has no actions\n", root)
	} else {
		fmt.Println(actionsResponsibility)
		if !yes {
			if !stdinIsTerminal() {
				fmt.Fprintln(os.Stderr, prefix+"refusing to approve without a terminal; review the above and pass --yes")
				return 1
			}
			fmt.Print("Approve these actions? [y/N] ")
			if !confirm(os.Stdin) {
				fmt.Println("pshield: nothing approved")
				return 1
			}
		}
	}
	// The store first: it needs root, so without root nothing is edited.
	gid := workspace.ActionStoreGroup(root)
	for i, p := range plans {
		if err := workspace.SaveActionFiles(configDir, root, p.name, &approvals[i], p.files, gid); err != nil {
			fmt.Fprintln(os.Stderr, prefix+err.Error())
			return 1
		}
	}
	for _, rel := range paths {
		if err := workspace.RewriteLockedFile(root, rel, inserts[rel].old, inserts[rel].content); err != nil {
			fmt.Fprintln(os.Stderr, prefix+err.Error())
			return 1
		}
	}
	record := approvals
	if len(requested) > 0 {
		replaced := make(map[string]bool, len(approvals))
		for _, a := range approvals {
			replaced[a.Rule] = true
		}
		for _, a := range defaults.ActionsApproved[root] {
			if !replaced[a.Rule] {
				record = append(record, a)
			}
		}
	}
	if err := pwd.SetActionApprovals(configDir, root, record); err != nil {
		fmt.Fprintln(os.Stderr, prefix+err.Error())
		return 1
	}
	for i, p := range plans {
		if err := workspace.PruneActionFiles(configDir, root, p.name, &approvals[i], defaults.ActionCopiesToKeep()); err != nil {
			fmt.Fprintf(os.Stderr, "%swarning: could not remove old approved copies: %v\n", prefix, err)
		}
	}
	if len(requested) == 0 {
		if err := workspace.RemoveOtherActionFiles(configDir, root, names); err != nil {
			fmt.Fprintf(os.Stderr, "%swarning: could not remove old approved copies: %v\n", prefix, err)
		}
	}
	if len(plans) > 0 {
		fmt.Printf("pshield: approved %d action(s) in %s/config.yaml\n", len(plans), configDir)
	}
	if !defaults.ActionsEnabled() {
		fmt.Println("pshield: note: workspace actions are disabled (workspace_actions: false), so they still do not run")
	}
	return 0
}

// describeGrants says who may call an action.
func describeGrants(grants []string) string {
	if len(grants) == 0 {
		return "nothing yet"
	}
	out := make([]string, len(grants))
	for i, g := range grants {
		out[i] = g
		if g == workspace.EveryCommand {
			out[i] = "EVERY command in this workspace"
		}
	}
	return strings.Join(out, ", ")
}

// forwardName is the action a new forward line in rel names.
func forwardName(cfg *workspace.Config, rel string) string {
	if names := cfg.ActionsUsing(rel); len(names) > 0 {
		return names[0]
	}
	return ""
}

// previousActionFiles returns the content of the action's approved copy by
// relative path, or nil if there is none to compare with.
func previousActionFiles(configDir, root string, cfg *workspace.Config, name string, approvals []policy.HookApproval) map[string][]byte {
	tree, err := cfg.CheckAction(configDir, root, name, approvals)
	if err != nil {
		return nil
	}
	out := map[string][]byte{}
	for _, rel := range cfg.Actions[name].Locks(root) {
		if f, err := workspace.ReadLockedFile(tree, rel); err == nil {
			out[rel] = f.Data
		}
	}
	return out
}

// describeAction prints what approving an action means: where it is, who may
// call it, how it runs, and every locked file, in full or, when an approved
// copy exists, what changed in it. Text from the config and the files passes
// through sanitizeLine.
func describeAction(w io.Writer, root string, cfg *workspace.Config, name string, files []*workspace.LockedFile, previous map[string][]byte) {
	a := cfg.Actions[name]
	fmt.Fprintf(w, "action %s in %s\n", name, a.File())
	fmt.Fprintf(w, "  granted to: %s\n", sanitizeLine(describeGrants(cfg.ActionGrants(name))))
	fmt.Fprintf(w, "  run: %s [arguments from the sandboxed tool]\n", sanitizeLine(quoteArgv(a.Run)))
	argv0 := workspace.ExpandHookArg(a.Run[0], root, "<approved copy>")
	if bin, err := workspace.LookHookBinary(argv0); err != nil {
		fmt.Fprintf(w, "    warning: %s\n", sanitizeLine(err.Error()))
	} else if bin != argv0 {
		fmt.Fprintf(w, "    runs: %s\n", bin)
	}
	if a.Cwd != "" {
		fmt.Fprintf(w, "  cwd: %s\n", sanitizeLine(a.Cwd))
	}
	keys := make([]string, 0, len(a.Env))
	for k := range a.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "  env: %s=%s\n", k, sanitizeLine(a.Env[k]))
	}
	h := a.Hook()
	fmt.Fprintf(w, "  timeout: %s\n", h.TimeoutDuration())
	if a.PassCallerEnv {
		fmt.Fprintln(w, "  WARNING: pass_caller_env is on. The sandboxed tool chooses this action's")
		fmt.Fprintln(w, "  environment (BASH_ENV, LD_PRELOAD, PATH), so it can run any code on the host.")
	}
	script, _ := a.ScriptPath()
	for _, f := range files {
		fmt.Fprintf(w, "  locked: %s (%d bytes, %s)\n", sanitizeLine(f.Path), len(f.Data), f.Sum())
		if f.Path == script && !workspace.IsShellScript(f.Data) {
			fmt.Fprintln(w, "    note: not a shell script, so call it with: pshield actions run "+name)
		}
		if bytes.IndexByte(f.Data, 0) >= 0 || !utf8.Valid(f.Data) {
			fmt.Fprintln(w, "    (binary; not shown)")
			continue
		}
		old, seen := previous[f.Path]
		if !seen {
			for _, line := range strings.Split(strings.TrimRight(string(f.Data), "\n"), "\n") {
				fmt.Fprintf(w, "    | %s\n", sanitizeLine(line))
			}
			continue
		}
		describeChange(w, old, f.Data)
	}
}

// describeChange prints what differs between two versions of a file: the
// region between their common first and last lines, whole.
func describeChange(w io.Writer, old, content []byte) {
	if bytes.Equal(old, content) {
		fmt.Fprintln(w, "    (unchanged since the last approval)")
		return
	}
	a, b := strings.Split(string(old), "\n"), strings.Split(string(content), "\n")
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	end := 0
	for end < len(a)-start && end < len(b)-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	fmt.Fprintf(w, "    changes since the last approval, from line %d:\n", start+1)
	for _, line := range a[start : len(a)-end] {
		fmt.Fprintf(w, "    - %s\n", sanitizeLine(line))
	}
	for _, line := range b[start : len(b)-end] {
		fmt.Fprintf(w, "    + %s\n", sanitizeLine(line))
	}
}
