// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"os"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
)

// runPwdGroup dispatches "pshield pwd allow|deny|list".
func runPwdGroup(args []string, d Defaults) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pshield pwd allow|deny|list [path]")
		return 1
	}
	verb := args[0]
	switch verb {
	case "allow", "deny":
		return runPwdCommand(verb, args[1:], d)
	case "list":
		return runPwdList(d)
	default:
		fmt.Fprintf(os.Stderr, "pshield pwd: unknown verb %q (expected allow, deny, or list)\n", verb)
		return 1
	}
}

// runPwdCommand handles "pshield pwd allow|deny [path]". Path defaults to
// $PWD when not supplied. cmd is "allow" or "deny".
func runPwdCommand(cmd string, args []string, d Defaults) int {
	dir := ""
	if len(args) > 0 {
		dir = args[0]
	} else {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			fmt.Fprintf(os.Stderr, "pshield: get working directory: %v\n", err)
			return 1
		}
	}

	var err error
	switch cmd {
	case "allow":
		err = pwd.AddAllow(d.ConfigDir, dir)
	case "deny":
		err = pwd.AddDeny(d.ConfigDir, dir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield pwd %s: %v\n", cmd, err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "pshield: added %q to pwd.%s in %s/config.yaml\n", dir, cmd, d.ConfigDir)
	return 0
}

// runPwdList handles "pshield pwd list" — prints the pwd.allow and pwd.deny
// sections of config.yaml.
func runPwdList(d Defaults) int {
	defaults, err := policy.LoadDefaults(d.ConfigDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield pwd list: %v\n", err)
		return 1
	}

	fmt.Println("pwd.allow:")
	if len(defaults.Pwd.Allow) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, e := range defaults.Pwd.Allow {
			fmt.Printf("  - %s\n", e)
		}
	}
	fmt.Println("pwd.deny:")
	if len(defaults.Pwd.Deny) == 0 {
		fmt.Println("  (none)")
	} else {
		for _, e := range defaults.Pwd.Deny {
			fmt.Printf("  - %s\n", e)
		}
	}
	return 0
}
