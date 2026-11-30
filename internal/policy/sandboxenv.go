// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import "fmt"

// SandboxEnvVar is set to "1" in every sandbox, so a process can tell it runs
// under pshield. BuildBwrapArgs sets it after every other variable (the
// allow pass-through, environment.overwrite, the proxy variables), so neither
// the host's value nor a profile or workspace can change what the tool starts
// with. It is a hint, not a security signal: the tool can unset it, and any
// process outside a sandbox can set it.
const SandboxEnvVar = "PSHIELD"

// CheckOverwriteKey rejects an environment.overwrite key pshield sets itself,
// which would otherwise be silently ignored.
func CheckOverwriteKey(key string) error {
	if key == SandboxEnvVar {
		return fmt.Errorf("%s is set by pshield in every sandbox and cannot be overwritten", key)
	}
	return nil
}
