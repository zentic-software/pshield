// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package launcher contains pshield's CLI dispatch and sandbox launch logic.
//
// Production binaries (cmd/pshield) call Main with the paths they were built
// for (internal/paths): /etc/pshield, and <prefix>/share/pshield and
// <prefix>/bin, where the prefix is /usr for the .deb and /usr/local
// otherwise. The integration tests re-exec their own test binary in a
// helper mode (PSHIELD_INTEGRATION_HELPER=1), which parses test-only path
// flags, fills Defaults, and calls Main. No flag changes these paths for a
// sandboxed run. Only the install-time `hook` and `aliases` subcommands take
// path overrides (see parseHookFlags), and those only choose where shell
// integration is written.
package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zentic-software/pshield/internal/version"
)

// Defaults holds the path constants that production hardcodes and tests
// override. Every value is a path, never user-supplied at the CLI layer
// for production binaries.
type Defaults struct {
	// ConfigDir is the directory containing /etc/pshield/config.yaml and
	// any /etc/pshield/<tool>.yaml user overrides.
	ConfigDir string
	// ShareDir is the directory containing vendor-default tool policies and
	// libpshield-trace.so (paths.ShareDir).
	ShareDir string
	// BridgeBinary is the path to the pshield-bridge binary that runs inside
	// the sandbox (paths.BinDir/pshield-bridge).
	BridgeBinary string
	// BinDir is the directory that holds the pshield binary itself; exe_var
	// shim symlinks point at BinDir/pshield (paths.BinDir).
	BinDir string
	// ShimDir is where exe_var shim symlinks (pshield-<tool> -> BinDir/pshield)
	// are created. When empty it resolves to the invoking user's per-user shim
	// dir (userShimDir): $XDG_DATA_HOME/pshield/bin, else ~/.local/share/pshield/bin.
	// Per-user so `pshield aliases install` needs no root; tamper-proofed by a
	// read-only bind mount of this dir into every sandbox. Override via
	// `aliases --shim-dir` (e.g. make install passes the real user's dir under sudo).
	ShimDir string
}

// MultiCallArgs implements busybox/git-style multi-call dispatch. exe_var tools
// route through a shim symlink named "pshield-<tool>" that points at the pshield
// binary; when pshield is exec'd via that symlink, argv0's basename carries the
// tool name. This turns `pshield-conda shell.posix activate` (what conda's shell
// function runs against CONDA_EXE) into `pshield run conda shell.posix activate`.
//
// Invoked as plain "pshield" (or anything without the "pshield-" prefix) it
// returns args unchanged. "pshield-bridge"/"pshield-service" are separate
// binaries, never symlinks to this one, but are excluded defensively.
func MultiCallArgs(argv0 string, args []string) []string {
	const prefix = "pshield-"
	base := filepath.Base(argv0)
	if !strings.HasPrefix(base, prefix) {
		return args
	}
	tool := strings.TrimPrefix(base, prefix)
	if tool == "" || tool == "bridge" || tool == "service" {
		return args
	}
	return append([]string{"run", tool}, args...)
}

// userShimDir returns the per-user directory holding exe_var shim symlinks,
// $XDG_DATA_HOME/pshield/bin (else ~/.local/share/pshield/bin), or "" if no
// home can be resolved. It is per-user so shim management needs no root.
func userShimDir() string {
	if x := os.Getenv("XDG_DATA_HOME"); x != "" {
		return filepath.Join(x, "pshield", "bin")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "pshield", "bin")
}

// Main is the entry point for both production and test-harness binaries.
// args is os.Args[1:]: everything after the binary name. Returns the exit
// code; callers use os.Exit(launcher.Main(...)).
func Main(args []string, defaults Defaults) int {
	if len(args) == 0 {
		printUsage()
		return 1
	}
	switch args[0] {
	case "version", "--version", "-v":
		// The vendor directory tells a .deb install (/usr/share/pshield) from a
		// tarball or source one (/usr/local/share/pshield).
		fmt.Println("pshield " + version.String())
		fmt.Println("vendor profiles: " + defaults.ShareDir)
		return 0
	case "run":
		return runFromSubcommand(args[1:], defaults)
	case "pwd":
		return runPwdGroup(args[1:], defaults)
	case "mount":
		return runMountGroup(args[1:], defaults)
	case "workspace", "ws":
		return runWorkspaceCommand(args[1:], defaults)
	case "actions":
		return runActionsCommand(args[1:])
	case "hook":
		return runHookGroup(args[1:], defaults)
	case "aliases":
		return runAliasesGroup(args[1:], defaults)
	default:
		printUsage()
		return 1
	}
}

// parseOwnFlags consumes pshield's own flags from args and returns the rest.
// The only recognised flag is --quiet (single- or double-dash, with optional
// =value form). Parsing stops at the first unrecognised flag or the first
// positional argument, so anything past that boundary passes through
// untouched.
func parseOwnFlags(args []string) (quiet bool, rest []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			rest = args[i:]
			return
		}
		name := strings.TrimLeft(arg, "-")
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
		}
		if name == "quiet" {
			quiet = true
			continue
		}
		rest = args[i:]
		return
	}
	return
}

// runFromSubcommand handles "pshield run [--quiet] PROFILE [toolArgs...]".
// Everything from the profile onward is forwarded to the tool verbatim, so
// tool flags whose names collide with pshield's --quiet pass through cleanly.
func runFromSubcommand(args []string, defaults Defaults) int {
	quiet, rest := parseOwnFlags(args)
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield run [--quiet] PROFILE [toolArgs...]")
		return 1
	}
	return runSandbox(rest[0], defaults, quiet, rest[1:])
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: pshield run [--quiet] PROFILE [toolArgs...]")
	fmt.Fprintln(os.Stderr, "  pshield run npm install lodash")
	fmt.Fprintln(os.Stderr, "  pshield run /path/to/config.yaml install")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Shell integration: alias TOOL='pshield run TOOL'")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Working-directory policy (requires root to edit):")
	fmt.Fprintln(os.Stderr, "  pshield pwd allow [path]    add path (default: $PWD) to config.yaml pwd.allow")
	fmt.Fprintln(os.Stderr, "  pshield pwd deny [path]     add path (default: $PWD) to config.yaml pwd.deny")
	fmt.Fprintln(os.Stderr, "  pshield pwd list            show current pwd.allow and pwd.deny entries")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Project registration (add, remove, and prune require root):")
	fmt.Fprintln(os.Stderr, "  pshield workspace add [path]     register project root (default: $PWD)")
	fmt.Fprintln(os.Stderr, "  pshield workspace remove [path]  unregister project root")
	fmt.Fprintln(os.Stderr, "  pshield workspace list           list registered workspaces")
	fmt.Fprintln(os.Stderr, "  pshield workspace prune          unregister every workspace whose root no longer exists")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Per-project mounts (edits <workspace>/.pshield/config.yaml; no root needed):")
	fmt.Fprintln(os.Stderr, "  pshield workspace mount add ro|rw PATH...     append to append.filesystem.{ro,rw}")
	fmt.Fprintln(os.Stderr, "  pshield workspace mount remove ro|rw PATH...  remove from append.filesystem.{ro,rw}")
	fmt.Fprintln(os.Stderr, "  pshield workspace mount list                  show per-project rw/ro mounts")
	fmt.Fprintln(os.Stderr, "  (alias: pshield ws ...)")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Workspace command hooks (allow requires root):")
	fmt.Fprintln(os.Stderr, "  pshield workspace hooks allow [--yes] [path]  review and approve commands[].hooks")
	fmt.Fprintln(os.Stderr, "  pshield workspace hooks list [path]           show rules with hooks and their approval")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Workspace actions (allow requires root):")
	fmt.Fprintln(os.Stderr, "  pshield workspace actions allow [--yes] [NAME...] [path]  review and approve actions:")
	fmt.Fprintln(os.Stderr, "  pshield workspace actions list [path]           show actions and their approval")
	fmt.Fprintln(os.Stderr, "  pshield actions [list]                          inside a sandbox: the granted actions")
	fmt.Fprintln(os.Stderr, "  pshield actions run NAME [ARG...]               inside a sandbox: run one on the host")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Site-wide filesystem mounts (requires root to edit):")
	fmt.Fprintln(os.Stderr, "  pshield mount add ro|rw [path]     append to config.yaml filesystem.{ro,rw}_append")
	fmt.Fprintln(os.Stderr, "  pshield mount remove ro|rw [path]  remove from config.yaml filesystem.{ro,rw}_append")
	fmt.Fprintln(os.Stderr, "  pshield mount list                 show current mount-append entries")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Shell aliases (per-user; no root needed):")
	fmt.Fprintln(os.Stderr, "  pshield aliases install          (re)write managed alias block in ~/.bashrc")
	fmt.Fprintln(os.Stderr, "  pshield aliases update           alias for install (idempotent refresh)")
	fmt.Fprintln(os.Stderr, "  pshield aliases uninstall        remove the managed block and shims")
	fmt.Fprintln(os.Stderr, "  pshield aliases list             show managed profiles and install method")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Shell hook for one profile (low-level; the primitive beneath pshield aliases):")
	fmt.Fprintln(os.Stderr, "  pshield hook install PROFILE     print bashrc line for PROFILE")
	fmt.Fprintln(os.Stderr, "  pshield hook uninstall PROFILE   remove the shim for PROFILE")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Other:")
	fmt.Fprintln(os.Stderr, "  pshield version                  print build version and exit")
}
