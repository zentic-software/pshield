// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package sandbox provides an OS-abstracted interface for launching sandboxed
// processes, along with portable helpers for token management, port forwarding
// registration, and filesystem path expansion.
//
// The Sandbox interface is the only OS-specific seam. On Linux it is
// implemented by BwrapSandbox (bwrap.go); future platforms add their own
// implementation behind build tags.
package sandbox

import (
	"os/exec"

	"github.com/zentic-software/pshield/internal/policy"
)

// Command describes the tool binary to run inside the sandbox.
type Command struct {
	// Path is the absolute path to the tool binary on the host.
	Path string
	// Args are the arguments to pass to the tool.
	Args []string
}

// Sandbox builds an *exec.Cmd that launches a sandboxed process.
type Sandbox interface {
	// Build returns an exec.Cmd ready to run the given tool inside a sandbox
	// configured according to the policy and options.
	Build(cfg *policy.Config, opts Options, tool Command) (*exec.Cmd, error)
}
