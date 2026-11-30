// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActionCopiesKept(t *testing.T) {
	load := func(content string) (*DefaultsConfig, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return LoadDefaults(dir)
	}
	for content, want := range map[string]int{
		"debug: false\n":          DefaultActionCopiesKept,
		"action_copies_kept: 0\n": 0,
		"action_copies_kept: 7\n": 7,
	} {
		d, err := load(content)
		if err != nil {
			t.Fatal(err)
		}
		if got := d.ActionCopiesToKeep(); got != want {
			t.Errorf("%q: got %d, want %d", content, got, want)
		}
	}
	if _, err := load("action_copies_kept: -1\n"); err == nil || !strings.Contains(err.Error(), "must not be negative") {
		t.Errorf("negative: %v", err)
	}
}
