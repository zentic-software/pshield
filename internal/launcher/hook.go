// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zentic-software/pshield/internal/policy"
)

// runHookGroup dispatches "pshield hook install|uninstall PROFILE".
func runHookGroup(args []string, d Defaults) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield hook install|uninstall [--config-dir D] [--share-dir D] [--bin-dir D] [--shim-dir D] PROFILE")
		return 1
	}
	verb := args[0]
	switch verb {
	case "install":
		return runInstallHook(args[1:], d)
	case "uninstall":
		return runUninstallHook(args[1:], d)
	default:
		fmt.Fprintf(os.Stderr, "pshield hook: unknown verb %q (expected install or uninstall)\n", verb)
		return 1
	}
}

// parseHookFlags consumes install-time path overrides from args. The hook
// subcommand accepts staging-install path flags (--config-dir, --share-dir,
// --bin-dir, --shim-dir) that runtime subcommands do not. These flags do not
// bypass any sandbox runtime check: they only choose which YAML the tool name
// is read from, where an exe_var shim symlink is created, and what it points at.
func parseHookFlags(args []string, d Defaults) (Defaults, []string, error) {
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		name := strings.TrimLeft(arg, "-")
		val := ""
		hasVal := false
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			val = name[idx+1:]
			name = name[:idx]
			hasVal = true
		}
		switch name {
		case "config-dir", "share-dir", "bin-dir", "shim-dir":
			if !hasVal {
				i++
				if i >= len(args) {
					return d, nil, fmt.Errorf("--%s requires an argument", name)
				}
				val = args[i]
			}
			switch name {
			case "config-dir":
				d.ConfigDir = val
			case "share-dir":
				d.ShareDir = val
			case "bin-dir":
				d.BinDir = val
			case "shim-dir":
				d.ShimDir = val
			}
		default:
			positional = append(positional, arg)
		}
	}
	return d, positional, nil
}

// runInstallHook handles "pshield hook install [--config-dir D] [--share-dir D] [--bin-dir D] [--shim-dir D] PROFILE".
// It prints the shell line(s) to append to ~/.bashrc for the given profile
// (see hookLine). For an exe_var profile it also creates the shim symlink
// ShimDir/pshield-TOOL -> BinDir/pshield.
func runInstallHook(args []string, d Defaults) int {
	d, positional, err := parseHookFlags(args, d)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield hook install: %v\n", err)
		return 1
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "usage: pshield hook install [--config-dir D] [--share-dir D] [--bin-dir D] [--shim-dir D] PROFILE")
		return 1
	}

	profile := positional[0]
	line, err := hookLine(d, profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield hook install: %v\n", err)
		return 1
	}
	fmt.Println(line)
	return 0
}

// hookLine returns the shell line(s) to add to the user's rc file for the
// given profile:
//   - method "alias" (default): alias TOOL="pshield run TOOL"
//   - method "exe_var":         export VAR=ShimDir/pshield-TOOL
//   - method "function":        the profile's verbatim install.function block
//     (for tools that are themselves shell functions, e.g. nvm, where neither an
//     alias nor an exe_var shim can intercept invocations)
//
// For exe_var tools VAR points at a shim symlink (ShimDir/pshield-TOOL ->
// BinDir/pshield). pshield is busybox-style multi-call (see MultiCallArgs), so
// invoking the symlink runs `pshield run TOOL`. Because the shim is a symlink to
// the root-owned pshield binary (no per-tool content), it can be created by a
// non-root user in their own ShimDir — so `pshield aliases install` needs no
// root, and a user-authored exe_var profile in /etc/pshield works exactly like
// a vendor one. The per-user ShimDir is ro-bound into every sandbox (see
// runSandbox) so a sandboxed tool with rw to an enclosing path cannot swap the
// symlink for a malicious target. An existing shim is left untouched.
//
// Shared by `pshield hook install` (prints the line) and `pshield aliases
// install` (collects lines into a managed block).
func hookLine(d Defaults, profile string) (string, error) {
	cfg, toolName, _, err := policy.LoadProfile(d.ConfigDir, d.ShareDir, profile)
	if err != nil {
		return "", fmt.Errorf("load policy for %q: %v", profile, err)
	}
	switch cfg.Install.Method {
	case "exe_var":
		shimDir := d.ShimDir
		if shimDir == "" {
			shimDir = userShimDir()
		}
		if shimDir == "" {
			return "", fmt.Errorf("cannot resolve shim dir for %q (no HOME/XDG_DATA_HOME)", toolName)
		}
		shimPath := filepath.Join(shimDir, "pshield-"+toolName)
		if _, statErr := os.Lstat(shimPath); statErr != nil {
			target := filepath.Join(d.BinDir, "pshield")
			if err := os.MkdirAll(shimDir, 0o755); err != nil {
				return "", fmt.Errorf("create shim dir %q: %v", shimDir, err)
			}
			if err := os.Symlink(target, shimPath); err != nil {
				return "", fmt.Errorf("create shim %q: %v", shimPath, err)
			}
		}
		return fmt.Sprintf("export %s=%s", cfg.Install.Var, shimPath), nil
	case "function":
		// The profile supplies a verbatim shell block (may span multiple lines).
		// It is emitted as-is into the managed rc block; the whole block is
		// removed together on uninstall/reinstall by stripAliasBlock.
		return strings.TrimRight(cfg.Install.Function, "\n"), nil
	default: // "alias" or empty
		return fmt.Sprintf("alias %s=\"pshield run %s\"", toolName, toolName), nil
	}
}

// removeWrapper deletes the exe_var shim symlink for a profile if present.
// No-op for alias-method tools or already-removed profiles. Shared by
// `pshield hook uninstall` and `pshield aliases uninstall`.
func removeWrapper(d Defaults, profile string) {
	cfg, toolName, _, err := policy.LoadProfile(d.ConfigDir, d.ShareDir, profile)
	if err != nil {
		return
	}
	if cfg.Install.Method == "exe_var" {
		shimDir := d.ShimDir
		if shimDir == "" {
			shimDir = userShimDir()
		}
		if shimDir != "" {
			os.Remove(filepath.Join(shimDir, "pshield-"+toolName)) //nolint:errcheck
		}
	}
}

// runUninstallHook handles "pshield hook uninstall [--config-dir D] [--share-dir D] [--bin-dir D] [--shim-dir D] PROFILE".
// For exe_var profiles it removes the shim symlink. It never edits the rc
// file: `pshield aliases uninstall` removes the managed block.
func runUninstallHook(args []string, d Defaults) int {
	d, positional, err := parseHookFlags(args, d)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield hook uninstall: %v\n", err)
		return 1
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "usage: pshield hook uninstall [--config-dir D] [--share-dir D] [--bin-dir D] [--shim-dir D] PROFILE")
		return 1
	}

	removeWrapper(d, positional[0])
	return 0
}
