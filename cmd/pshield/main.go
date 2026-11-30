// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// pshield is a generic sandboxing wrapper for developer tools.
//
// Install it via shell aliases in ~/.bashrc (preferred):
//
//	alias npm='pshield run npm'
//	alias pip='pshield run pip'
//
// All sandbox launch logic lives in internal/launcher. This binary is a
// thin entry point that calls launcher.Main with the install paths it was
// built for (internal/paths). Paths are overwritten only for tests.
package main

import (
	"os"
	"path/filepath"

	"github.com/zentic-software/pshield/internal/launcher"
	"github.com/zentic-software/pshield/internal/paths"
)

func main() {
	// Busybox-style multi-call: when invoked via an exe_var shim symlink named
	// "pshield-<tool>", rewrite to "run <tool> ...". A no-op for plain pshield.
	args := launcher.MultiCallArgs(os.Args[0], os.Args[1:])
	os.Exit(launcher.Main(args, launcher.Defaults{
		ConfigDir:    paths.ConfigDir,
		ShareDir:     paths.ShareDir,
		BridgeBinary: filepath.Join(paths.BinDir, "pshield-bridge"),
		BinDir:       paths.BinDir,
	}))
}
