// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/workspace"
)

// runWorkspaceCommand handles "pshield workspace add|remove|list [path]" and
// "pshield workspace prune". add/remove/prune require root (writing
// /etc/pshield/config.yaml). list does not.
func runWorkspaceCommand(args []string, d Defaults) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield workspace add|remove|list [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace prune")
		fmt.Fprintln(os.Stderr, "       pshield workspace mount add|remove [--relative] [--file NAME] ro|rw PATH...")
		fmt.Fprintln(os.Stderr, "       pshield workspace mount list")
		fmt.Fprintln(os.Stderr, "       pshield workspace hooks allow [--yes] [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace hooks list [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace actions allow [--yes] [NAME...] [path]")
		fmt.Fprintln(os.Stderr, "       pshield workspace actions list [path]")
		return 1
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "list":
		return runWorkspaceList(d.ConfigDir)
	case "add":
		return runWorkspaceAdd(d.ConfigDir, rest)
	case "remove", "rm":
		return runWorkspaceRemove(d.ConfigDir, rest)
	case "prune":
		return runWorkspacePrune(d.ConfigDir, rest)
	case "mount":
		return runWorkspaceMount(d.ConfigDir, rest)
	case "hooks":
		return runWorkspaceHooks(d.ConfigDir, rest)
	case "actions":
		return runWorkspaceActions(d.ConfigDir, rest)
	default:
		fmt.Fprintf(os.Stderr, "pshield workspace: unknown action %q (expected add, remove, list, prune, mount, hooks, or actions)\n", action)
		return 1
	}
}

func runWorkspaceList(configDir string) int {
	roots, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace list: %v\n", err)
		return 1
	}
	if len(roots) == 0 {
		fmt.Println("No workspaces registered.")
		return 0
	}
	for _, r := range roots {
		if sandbox.Missing(r) {
			fmt.Printf("%s  (missing: sudo pshield workspace prune)\n", r)
			continue
		}
		fmt.Println(r)
	}
	return 0
}

func runWorkspaceAdd(configDir string, positional []string) int {
	path, err := resolveWorkspaceArg(positional)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		return 1
	}

	pwdCfg, err := pwd.Load(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		return 1
	}
	if err := pwd.Check(pwdCfg, path); err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		fmt.Fprintln(os.Stderr, "  allow it first with: sudo pshield pwd allow "+path)
		return 1
	}

	// Register the real path: a symlink along the way would be a second trust
	// anchor, and one inside a sandbox-writable directory could be repointed
	// at a tree holding a config of the tool's choosing. The launcher pins
	// real directories only. pwd.allow was checked on the path as typed (the
	// spelling the shell uses at run time); the real path must still clear
	// pwd.deny.
	if real := sandbox.ProtectedDir(path); real != path {
		if err := pwd.Check(&pwd.Config{Allow: []string{real}, Deny: pwdCfg.Deny}, real); err != nil {
			fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stdout, "pshield: %q resolves to %q; registering the real path\n", path, real)
		path = real
	}

	existing, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		return 1
	}
	if err := workspace.CheckDuplicate(path, existing); err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		return 1
	}

	if err := pwd.AddWorkspaceRoot(configDir, path); err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "pshield: registered workspace %q in %s/config.yaml\n", path, configDir)
	showExistingConfig(path)
	return 0
}

// showExistingConfig prints the workspace config files that already have
// settings at registration time: the root config file and every file it
// includes, verbatim and in load order, so together they are the whole
// config the run will use. Registering is what makes the files trusted, and
// until now any sandboxed tool with write access to the directory could have
// written them, so this is the moment for the user to review them. Control
// and bidi characters are replaced so a file cannot drive or disguise the
// terminal output.
func showExistingConfig(root string) {
	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace add: warning: runs here will fail until this is fixed: %v\n", err)
		return
	}
	for _, f := range cfg.Files() {
		data, err := os.ReadFile(f.Path())
		if err != nil || !hasSettings(string(data)) {
			continue
		}
		fmt.Fprintf(os.Stdout, "pshield: %s already has settings, which are now trusted. Review them:\n", f.Path())
		for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
			fmt.Fprintf(os.Stdout, "  | %s\n", sanitizeLine(line))
		}
	}
	n := 0
	for i := range cfg.Commands {
		if cfg.Commands[i].HasHooks() {
			n++
		}
	}
	if n > 0 {
		fmt.Fprintf(os.Stdout, "pshield: %d commands rule(s) have hooks, which run on the host and are not trusted by registering; they run only once approved with: sudo pshield workspace hooks allow\n", n)
	}
	if n := len(cfg.Actions); n > 0 {
		fmt.Fprintf(os.Stdout, "pshield: %d action(s) run on the host at a sandboxed tool's request and are not trusted by registering; they run only once approved with: sudo pshield workspace actions allow\n", n)
	}
}

// hasSettings reports whether a YAML document has any line that is neither
// blank nor a comment.
func hasSettings(doc string) bool {
	for _, line := range strings.Split(doc, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

// sanitizeLine replaces control characters (except tab), bidi controls, and
// invalid UTF-8 with '?'.
func sanitizeLine(line string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return r
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(line, "?"))
}

func runWorkspaceRemove(configDir string, positional []string) int {
	path, err := resolveWorkspaceArg(positional)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace remove: %v\n", err)
		return 1
	}
	// add stores the real path, so remove accepts either spelling.
	for _, p := range []string{path, sandbox.ProtectedDir(path)} {
		if err := unregisterWorkspace(configDir, p); err != nil {
			fmt.Fprintf(os.Stderr, "pshield workspace remove: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(os.Stdout, "pshield: unregistered workspace %q from %s/config.yaml\n", path, configDir)
	return 0
}

// runWorkspacePrune unregisters every workspace whose root no longer exists,
// as remove would one by one. A run whose writable mounts cover such a root
// refuses to start, since it could recreate the root with a config the next
// run there would trust. A workspace on a drive that is not mounted counts
// as missing too, so the removed roots are printed.
func runWorkspacePrune(configDir string, positional []string) int {
	if len(positional) > 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield workspace prune")
		return 1
	}
	roots, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace prune: %v\n", err)
		return 1
	}
	n := 0
	for _, r := range roots {
		if !sandbox.Missing(r) {
			continue
		}
		if err := unregisterWorkspace(configDir, r); err != nil {
			fmt.Fprintf(os.Stderr, "pshield workspace prune: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stdout, "pshield: unregistered missing workspace %q from %s/config.yaml\n", r, configDir)
		n++
	}
	if n == 0 {
		fmt.Println("No missing workspaces.")
	}
	return 0
}

// unregisterWorkspace removes root from the workspaces: list, along with its
// hook and action approvals: registering it again must not bring back what
// was approved for whatever the tree held then.
func unregisterWorkspace(configDir, root string) error {
	if err := pwd.RemoveWorkspaceRoot(configDir, root); err != nil {
		return err
	}
	if err := pwd.SetHookApprovals(configDir, root, nil); err != nil {
		return err
	}
	if err := pwd.SetActionApprovals(configDir, root, nil); err != nil {
		return err
	}
	return workspace.RemoveActionFiles(configDir, root)
}

// resolveWorkspaceArg returns an absolute cleaned path from positional[0],
// defaulting to $PWD. Relative paths are rejected to avoid sudo cwd
// confusion — when run via sudo, the user's cwd and root's cwd may differ.
func resolveWorkspaceArg(positional []string) (string, error) {
	if len(positional) > 1 {
		return "", fmt.Errorf("expected at most one path argument, got %d", len(positional))
	}
	if len(positional) == 1 {
		path := positional[0]
		if !filepath.IsAbs(path) {
			return "", fmt.Errorf("path %q must be absolute", path)
		}
		return filepath.Clean(path), nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}
	return filepath.Clean(cwd), nil
}

// runWorkspaceMount handles
// "pshield workspace mount add|remove [--relative] [--file NAME] ro|rw PATH..."
// and "pshield workspace mount list". It edits append.filesystem.{rw,ro} in
// the config of the registered workspace enclosing $PWD — the same walk-up
// the launcher uses at run time, so the edit lands in a file that will
// actually be honored. add writes the root config file unless --file names
// one it includes; remove edits whichever files hold the entry, or only the
// --file one. No root needed: the files are in the user's project tree
// (registration, which gates honoring them, is what needs root).
func runWorkspaceMount(configDir string, args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: pshield workspace mount add|remove [--relative] [--file NAME] ro|rw PATH...")
		fmt.Fprintln(os.Stderr, "       pshield workspace mount list")
		fmt.Fprintln(os.Stderr, "  --relative  store plain paths as {project_root}/<path from the workspace root>")
		fmt.Fprintln(os.Stderr, "              so a committed config works wherever the project is checked out")
		fmt.Fprintln(os.Stderr, "  --file      edit this file in .pshield/: the root config file or one listed")
		fmt.Fprintln(os.Stderr, "              in its include: (default: add to the root file, remove from any)")
		return 1
	}
	if len(args) == 0 {
		return usage()
	}
	verb := args[0]
	relative := false
	file := ""
	if verb == "add" || verb == "remove" || verb == "rm" {
		rest := []string{verb}
		for i := 1; i < len(args); i++ {
			switch a := args[i]; {
			case a == "--relative":
				relative = true
			case a == "--file":
				if i+1 == len(args) {
					return usage()
				}
				i++
				file = args[i]
			case strings.HasPrefix(a, "--file="):
				file = strings.TrimPrefix(a, "--file=")
			default:
				rest = append(rest, a)
			}
		}
		args = rest
	}
	switch verb {
	case "list":
		if len(args) != 1 {
			return usage()
		}
	case "add", "remove", "rm":
		if len(args) < 3 {
			return usage()
		}
		if args[1] != "ro" && args[1] != "rw" {
			fmt.Fprintf(os.Stderr, "pshield workspace mount %s: mode must be ro or rw, got %q\n", verb, args[1])
			return 1
		}
	default:
		fmt.Fprintf(os.Stderr, "pshield workspace mount: unknown verb %q (expected add, remove, or list)\n", verb)
		return 1
	}

	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace mount: get working directory: %v\n", err)
		return 1
	}
	roots, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace mount: %v\n", err)
		return 1
	}
	root := workspace.FindRoot(cwd, roots)
	if root == "" {
		fmt.Fprintf(os.Stderr, "pshield workspace mount: %s is not inside a registered workspace\n", cwd)
		fmt.Fprintln(os.Stderr, "  register the project root first with: sudo pshield workspace add [path]")
		return 1
	}

	if verb == "list" {
		return runWorkspaceMountList(root)
	}

	mode := args[1]
	paths := make([]string, 0, len(args)-2)
	for _, a := range args[2:] {
		paths = append(paths, normalizeMountArg(cwd, root, a, relative))
	}

	if verb == "add" {
		edits, err := workspace.AppendMounts(root, file, mode, paths, sandbox.ExpandPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield workspace mount add: %v\n", err)
			return 1
		}
		for _, e := range edits {
			if e.Done {
				fmt.Fprintf(os.Stdout, "pshield: added %q to append.filesystem.%s in %s\n", e.Path, mode, e.File)
			} else {
				fmt.Fprintf(os.Stdout, "pshield: %q is already in append.filesystem.%s of %s\n", e.Path, mode, e.File)
			}
		}
		return 0
	}

	edits, err := workspace.RemoveMounts(root, file, mode, paths, sandbox.ExpandPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace mount remove: %v\n", err)
		return 1
	}
	if len(edits) == 0 {
		where := "any config file of " + root
		if file != "" {
			where = file
		}
		fmt.Fprintf(os.Stdout, "pshield: not present in append.filesystem.%s of %s\n", mode, where)
		return 0
	}
	for _, e := range edits {
		if e.Done {
			fmt.Fprintf(os.Stdout, "pshield: removed %q from append.filesystem.%s in %s\n", e.Path, mode, e.File)
		} else {
			fmt.Fprintf(os.Stdout, "pshield: %q is not in %s; it is in append.filesystem.%s of %s\n", e.Path, file, mode, e.File)
		}
	}
	return 0
}

// runWorkspaceMountList prints the workspace's per-project filesystem
// entries from both sections (overwrite entries are shown too, since they
// change what the sandbox sees just as much), file by file in load order.
func runWorkspaceMountList(root string) int {
	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield workspace mount list: %v\n", err)
		return 1
	}
	fmt.Printf("workspace: %s\n", root)
	// Entries are shown as written; a {project_root} entry also gets the
	// location it resolves to for this checkout.
	resolved := func(p string) string {
		if !strings.Contains(p, policy.ProjectRootToken) {
			return p
		}
		return fmt.Sprintf("%s (= %s)", p, filepath.Clean(workspace.ExpandProjectRoot(p, root)))
	}
	show := func(label string, ms []policy.Mount) {
		if len(ms) == 0 {
			return
		}
		fmt.Printf("%s:\n", label)
		for _, m := range ms {
			if m.IsRemap() {
				fmt.Printf("  - %s -> %s\n", resolved(m.Host), resolved(m.Sandbox))
			} else {
				fmt.Printf("  - %s\n", resolved(m.Host))
			}
		}
	}
	for _, f := range cfg.Files() {
		fmt.Printf("config:    %s\n", f.Path())
		show("append.filesystem.rw", f.Append.Filesystem.RW)
		show("append.filesystem.ro", f.Append.Filesystem.RO)
		show("overwrite.filesystem.rw", f.Overwrite.Filesystem.RW)
		show("overwrite.filesystem.ro", f.Overwrite.Filesystem.RO)
	}
	if len(cfg.Append.Filesystem.RW)+len(cfg.Append.Filesystem.RO)+
		len(cfg.Overwrite.Filesystem.RW)+len(cfg.Overwrite.Filesystem.RO) == 0 {
		fmt.Println("(no per-project rw/ro mounts)")
	}
	return 0
}

// normalizeMountArg makes a plain relative path absolute against cwd (a
// relative bind source would be meaningless to bwrap) and cleans it. Entries
// starting with $, ~, or {project_root} are kept verbatim so a committed
// config can stay portable ('$HOME/.cache/foo', '{project_root}/../shared');
// they are expanded at run time. (A {project_root} entry must not be cleaned
// here: lexically, "{project_root}/.." would collapse to ".".)
//
// With relative set, a plain path is stored relative to the workspace root as
// "{project_root}/<rel>" (or bare "{project_root}" for the root itself), even
// when it lies outside the root ("{project_root}/../.git/modules/x").
func normalizeMountArg(cwd, root, arg string, relative bool) string {
	if strings.HasPrefix(arg, "$") || strings.HasPrefix(arg, "~") ||
		strings.HasPrefix(arg, policy.ProjectRootToken) {
		return arg
	}
	if !filepath.IsAbs(arg) {
		arg = filepath.Join(cwd, arg)
	}
	arg = filepath.Clean(arg)
	if !relative {
		return arg
	}
	rel, err := filepath.Rel(root, arg)
	if err != nil {
		return arg
	}
	if rel == "." {
		return policy.ProjectRootToken
	}
	return policy.ProjectRootToken + "/" + filepath.ToSlash(rel)
}
