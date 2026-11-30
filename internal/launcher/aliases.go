// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/zentic-software/pshield/internal/policy"
)

// Markers delimiting the pshield-managed block in the user's shell rc file.
// The Makefile's install-aliases/uninstall-aliases targets run `pshield
// aliases`, so a block written by either path is recognised and cleanly
// replaced/removed by the other.
const (
	aliasesBeginMarker = "# pshield aliases begin"
	aliasesEndMarker   = "# pshield aliases end"
)

// runAliasesGroup dispatches "pshield aliases install|update|uninstall|list".
//
// Unlike `pshield hook`, a low-level primitive that prints the line for one
// profile, this command manages the whole marker-delimited block in the user's
// rc file end to end (`make install-aliases` runs it): it discovers
// every installed tool profile, regenerates the block between the markers, and
// can remove it again. It needs no root and no source tree, so it is the path a
// user who installed pshield from a .deb/tarball uses to set up or refresh
// shell integration.
func runAliasesGroup(args []string, d Defaults) int {
	if len(args) == 0 {
		printAliasesUsage()
		return 1
	}
	verb := args[0]
	rcFile, d, tools, err := parseAliasesFlags(args[1:], d)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield aliases: %v\n", err)
		return 1
	}

	switch verb {
	case "install", "update":
		return runAliasesInstall(rcFile, d, tools)
	case "uninstall", "remove":
		return runAliasesUninstall(rcFile, d, tools)
	case "list":
		return runAliasesList(rcFile, d, tools)
	default:
		fmt.Fprintf(os.Stderr, "pshield aliases: unknown verb %q (expected install, update, uninstall, or list)\n", verb)
		return 1
	}
}

// parseAliasesFlags consumes --rc-file plus the standard path overrides
// (--config-dir, --share-dir, --bin-dir, reused via parseHookFlags) and returns
// the resolved rc-file path, the adjusted Defaults, and any explicit tool names
// passed as positionals (empty means "all discovered profiles").
func parseAliasesFlags(args []string, d Defaults) (string, Defaults, []string, error) {
	rcFile := ""
	var rest []string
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
		if name == "rc-file" || name == "bashrc" {
			if !hasVal {
				i++
				if i >= len(args) {
					return "", d, nil, fmt.Errorf("--%s requires an argument", name)
				}
				val = args[i]
			}
			rcFile = val
			continue
		}
		rest = append(rest, arg)
	}

	d, tools, err := parseHookFlags(rest, d)
	if err != nil {
		return "", d, nil, err
	}

	if rcFile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", d, nil, fmt.Errorf("resolve home directory: %v", err)
		}
		rcFile = filepath.Join(home, ".bashrc")
	}
	return rcFile, d, tools, nil
}

// discoverProfiles returns the sorted set of tool names for which a profile
// YAML exists in either ShareDir (vendor defaults) or ConfigDir (user
// overrides). config.yaml is excluded — it is site config, not a tool profile.
// This mirrors the Makefile's TOOLS derivation but reads the installed dirs
// rather than the source tree.
func discoverProfiles(d Defaults) []string {
	set := map[string]bool{}
	for _, dir := range []string{d.ShareDir, d.ConfigDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			base, ok := policy.ProfileBaseName(e.Name())
			if !ok || base == "config" {
				continue
			}
			set[base] = true
		}
	}
	tools := make([]string, 0, len(set))
	for t := range set {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	return tools
}

// stripAliasBlock removes the marker-delimited pshield block (markers included)
// from content, leaving everything else untouched. Trailing whitespace left
// behind is trimmed by the caller before re-appending.
func stripAliasBlock(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	skipping := false
	for _, l := range lines {
		switch strings.TrimSpace(l) {
		case aliasesBeginMarker:
			skipping = true
			continue
		case aliasesEndMarker:
			skipping = false
			continue
		}
		if skipping {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func runAliasesInstall(rcFile string, d Defaults, tools []string) int {
	if len(tools) == 0 {
		tools = discoverProfiles(d)
	}
	if len(tools) == 0 {
		fmt.Fprintf(os.Stderr, "pshield aliases install: no tool profiles found in %s or %s\n", d.ConfigDir, d.ShareDir)
		return 1
	}

	var b strings.Builder
	b.WriteString(aliasesBeginMarker + "\n")
	count := 0
	for _, t := range tools {
		line, err := hookLine(d, t)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield aliases install: skipping %q: %v\n", t, err)
			continue
		}
		b.WriteString(line + "\n")
		count++
	}
	b.WriteString(aliasesEndMarker + "\n")

	if count == 0 {
		fmt.Fprintln(os.Stderr, "pshield aliases install: no usable profiles; rc file unchanged")
		return 1
	}

	if err := replaceManagedBlock(rcFile, b.String()); err != nil {
		fmt.Fprintf(os.Stderr, "pshield aliases install: %v\n", err)
		return 1
	}

	fmt.Printf("pshield: wrote %d alias hook(s) to %s\n", count, rcFile)
	fmt.Printf("         run: source %s   (or open a new shell)\n", rcFile)
	return 0
}

// replaceManagedBlock rewrites rcFile with any existing managed block removed
// and the new block appended after the surviving content (separated by one
// blank line). The file's existing mode is preserved; a new file is created
// 0644. Because it rewrites in place rather than chowning, an existing file
// keeps its owner.
func replaceManagedBlock(rcFile, block string) error {
	var mode os.FileMode = 0o644
	existing, err := os.ReadFile(rcFile)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %v", rcFile, err)
	}
	if err == nil {
		if fi, statErr := os.Stat(rcFile); statErr == nil {
			mode = fi.Mode().Perm()
		}
	}

	body := strings.TrimRight(stripAliasBlock(string(existing)), "\n")
	var out string
	if body == "" {
		out = block
	} else {
		out = body + "\n\n" + block
	}
	if err := os.WriteFile(rcFile, []byte(out), mode); err != nil {
		return fmt.Errorf("write %s: %v", rcFile, err)
	}
	return nil
}

func runAliasesUninstall(rcFile string, d Defaults, tools []string) int {
	// Remove the exe_var shims of the affected tools. When no explicit list is
	// given, scan every discoverable profile so stale shims are removed too.
	if len(tools) == 0 {
		tools = discoverProfiles(d)
	}
	for _, t := range tools {
		removeWrapper(d, t)
	}

	existing, err := os.ReadFile(rcFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("pshield: %s does not exist; nothing to remove\n", rcFile)
			return 0
		}
		fmt.Fprintf(os.Stderr, "pshield aliases uninstall: read %s: %v\n", rcFile, err)
		return 1
	}

	if !strings.Contains(string(existing), aliasesBeginMarker) {
		fmt.Printf("pshield: no managed block found in %s\n", rcFile)
		return 0
	}

	body := strings.TrimRight(stripAliasBlock(string(existing)), "\n") + "\n"
	mode := os.FileMode(0o644)
	if fi, statErr := os.Stat(rcFile); statErr == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.WriteFile(rcFile, []byte(body), mode); err != nil {
		fmt.Fprintf(os.Stderr, "pshield aliases uninstall: write %s: %v\n", rcFile, err)
		return 1
	}
	fmt.Printf("pshield: removed managed alias block from %s\n", rcFile)
	return 0
}

func runAliasesList(rcFile string, d Defaults, tools []string) int {
	if len(tools) == 0 {
		tools = discoverProfiles(d)
	}
	if len(tools) == 0 {
		fmt.Printf("pshield: no tool profiles found in %s or %s\n", d.ConfigDir, d.ShareDir)
		return 0
	}

	present := false
	if data, err := os.ReadFile(rcFile); err == nil {
		present = strings.Contains(string(data), aliasesBeginMarker)
	}
	if present {
		fmt.Printf("Managed block present in %s. Tool profiles:\n", rcFile)
	} else {
		fmt.Printf("No managed block in %s yet (run: pshield aliases install). Tool profiles:\n", rcFile)
	}
	for _, t := range tools {
		method := "alias"
		if cfg, _, _, err := policy.LoadProfile(d.ConfigDir, d.ShareDir, t); err == nil && cfg.Install.Method != "" {
			method = cfg.Install.Method
		}
		fmt.Printf("  %-16s %s\n", t, method)
	}
	return 0
}

func printAliasesUsage() {
	fmt.Fprintln(os.Stderr, "usage: pshield aliases install|update|uninstall|list [--rc-file PATH] [TOOL...]")
	fmt.Fprintln(os.Stderr, "  install/update   (re)write the managed alias block for all installed profiles")
	fmt.Fprintln(os.Stderr, "  uninstall        remove the managed block and any exe_var shims")
	fmt.Fprintln(os.Stderr, "  list             show profiles that would be managed and their install method")
	fmt.Fprintln(os.Stderr, "  --rc-file PATH   target shell rc file (default: ~/.bashrc)")
	fmt.Fprintln(os.Stderr, "  TOOL...          restrict to specific profiles (default: all discovered)")
}
