// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestUserNSHint(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	t.Setenv(policy.SandboxEnvVar, "")
	cases := []struct {
		name                string
		code                int
		restricted, bwrapOK func() bool
		want                bool
	}{
		{"bwrap cannot build a sandbox", 1, yes, no, true},
		{"the tool's own exit code 1", 1, yes, yes, false},
		{"no restriction", 1, no, no, false},
		{"another exit code", 2, yes, no, false},
		{"success", 0, yes, no, false},
	}
	for _, c := range cases {
		got := userNSHint(c.code, c.restricted, c.bwrapOK)
		if (got != "") != c.want {
			t.Errorf("%s: hint = %q, want hint: %v", c.name, got, c.want)
		}
		if c.want && !strings.Contains(got, "apparmor_restrict_unprivileged_userns") {
			t.Errorf("%s: the hint does not name the cause: %q", c.name, got)
		}
	}
}

// Inside a sandbox bwrap is not expected to work, so no hint there.
func TestUserNSHint_NotInsideASandbox(t *testing.T) {
	t.Setenv(policy.SandboxEnvVar, "1")
	if got := userNSHint(1, func() bool { return true }, func() bool { return false }); got != "" {
		t.Errorf("hint inside a sandbox: %q", got)
	}
}
