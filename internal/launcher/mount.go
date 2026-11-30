// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"os"

	"github.com/zentic-software/pshield/internal/policy"
)

// runMountGroup dispatches "pshield mount add|remove ro|rw [path]" and
// "pshield mount list".
func runMountGroup(args []string, d Defaults) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield mount add|remove ro|rw [path]")
		fmt.Fprintln(os.Stderr, "       pshield mount list")
		return 1
	}
	verb := args[0]
	switch verb {
	case "add", "remove":
		if len(args) < 2 {
			fmt.Fprintf(os.Stderr, "usage: pshield mount %s ro|rw [path]\n", verb)
			return 1
		}
		mode := args[1]
		if mode != "ro" && mode != "rw" {
			fmt.Fprintf(os.Stderr, "pshield mount %s: mode must be ro or rw, got %q\n", verb, mode)
			return 1
		}
		return runMountCommand(verb, mode, args[2:], d)
	case "list":
		return runMountList(d)
	default:
		fmt.Fprintf(os.Stderr, "pshield mount: unknown verb %q (expected add, remove, or list)\n", verb)
		return 1
	}
}

// runMountCommand handles "pshield mount add|remove ro|rw [path]". Path
// defaults to $PWD when not supplied. verb is "add" or "remove"; mode is
// "ro" or "rw".
func runMountCommand(verb, mode string, args []string, d Defaults) int {
	path := ""
	if len(args) > 0 {
		path = args[0]
	} else {
		var err error
		path, err = os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield: get working directory: %v\n", err)
			return 1
		}
	}

	var err error
	switch {
	case verb == "add" && mode == "ro":
		err = policy.AppendROMount(d.ConfigDir, path)
	case verb == "add" && mode == "rw":
		err = policy.AppendRWMount(d.ConfigDir, path)
	case verb == "remove" && mode == "ro":
		err = policy.RemoveROMount(d.ConfigDir, path)
	case verb == "remove" && mode == "rw":
		err = policy.RemoveRWMount(d.ConfigDir, path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield mount %s: %v\n", verb, err)
		return 1
	}

	list := mode + "_append"
	switch verb {
	case "add":
		fmt.Fprintf(os.Stdout, "pshield: added %q to filesystem.%s in %s/config.yaml\n", path, list, d.ConfigDir)
	case "remove":
		fmt.Fprintf(os.Stdout, "pshield: removed %q from filesystem.%s in %s/config.yaml\n", path, list, d.ConfigDir)
	}
	return 0
}

// runMountList handles "pshield mount list" — prints filesystem.ro_append
// and filesystem.rw_append from config.yaml.
func runMountList(d Defaults) int {
	defaults, err := policy.LoadDefaults(d.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield mount list: %v\n", err)
		return 1
	}

	fmt.Println("filesystem.ro_append:")
	if len(defaults.Filesystem.ROAppend) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, e := range defaults.Filesystem.ROAppend {
			fmt.Printf("  - %s\n", e)
		}
	}
	fmt.Println("filesystem.rw_append:")
	if len(defaults.Filesystem.RWAppend) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, e := range defaults.Filesystem.RWAppend {
			fmt.Printf("  - %s\n", e)
		}
	}
	return 0
}
