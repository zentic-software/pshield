// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"os"
	"os/exec"
	"strings"

	"github.com/zentic-software/pshield/internal/policy"
)

// userNSSysctl is Ubuntu's switch (24.04 and later) that leaves a process
// without capabilities in a user namespace it creates, unless an AppArmor
// profile allows it one. bwrap needs them to build any sandbox.
const userNSSysctl = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

// userNSHintText explains a bwrap that cannot build a sandbox at all. bwrap
// only says "Operation not permitted" about whatever step failed first.
const userNSHintText = `pshield: bwrap could not build the sandbox: this system restricts unprivileged user
  namespaces (kernel.apparmor_restrict_unprivileged_userns=1), and no AppArmor profile allows bwrap one.
  On Ubuntu, enable the distribution's own profile for bwrap:
    sudo apt install apparmor-profiles
    sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
    sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
`

// userNSHint returns userNSHintText when a run that ended with code 1 failed
// because bwrap cannot build a sandbox here, and "" otherwise. Exit code 1 is
// also any tool's own failure, so the cause is confirmed: the restriction is
// on, and a minimal bwrap fails too. Not inside a sandbox, where bwrap is not
// expected to work.
func userNSHint(code int, restricted func() bool, bwrapWorks func() bool) string {
	if code != 1 || os.Getenv(policy.SandboxEnvVar) == "1" || !restricted() || bwrapWorks() {
		return ""
	}
	return userNSHintText
}

func userNSRestricted() bool {
	b, err := os.ReadFile(userNSSysctl)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// minimalBwrapWorks runs bwrap with the namespaces every pshield sandbox
// uses and nothing else.
func minimalBwrapWorks(bwrapPath string) func() bool {
	return func() bool {
		return exec.Command(bwrapPath, "--unshare-net", "--unshare-pid", "--ro-bind", "/", "/", "--", "true").Run() == nil
	}
}
