// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package banner

import (
	"reflect"
	"testing"
)

func TestSandboxLines_Actions(t *testing.T) {
	got := sandboxLines("claude", "/p.yaml", "claude **", "abc", nil, nil, []string{"a", "b"})
	want := []string{
		"sandboxing claude",
		"profile: /p.yaml",
		"command rule: claude **",
		"actions: a, b",
		"logs:    journalctl --user -u pshield-service | grep abc",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, l := range sandboxLines("t", "/p", "", "abc", nil, nil, nil) {
		if len(l) >= 8 && l[:8] == "actions:" {
			t.Errorf("a run with no actions shows %q", l)
		}
	}
}
