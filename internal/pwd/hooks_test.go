// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package pwd

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestSetHookApprovals(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, configFile)
	if err := os.WriteFile(p, []byte("# site config\nworkspaces:\n  - /w/a\n  - /w/b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := []policy.HookApproval{{Rule: "sha256:1", Files: map[string]string{"compose.yaml": "sha256:2"}}}
	b := []policy.HookApproval{{Rule: "sha256:3"}}
	for _, step := range []struct {
		root      string
		approvals []policy.HookApproval
	}{{"/w/a", a}, {"/w/b", b}, {"/w/a", b}} {
		if err := SetHookApprovals(dir, step.root, step.approvals); err != nil {
			t.Fatal(err)
		}
	}
	d, err := policy.LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.HooksApproved, map[string][]policy.HookApproval{"/w/a": b, "/w/b": b}) {
		t.Errorf("HooksApproved = %+v", d.HooksApproved)
	}
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "# site config") {
		t.Error("the comment was lost")
	}

	for _, root := range []string{"/w/a", "/w/b", "/w/none"} {
		if err := SetHookApprovals(dir, root, nil); err != nil {
			t.Fatal(err)
		}
	}
	data, _ = os.ReadFile(p)
	if strings.Contains(string(data), hooksApprovedKey) {
		t.Errorf("an empty hooks_approved mapping was left:\n%s", data)
	}
	if roots, _ := LoadWorkspaceRoots(dir); len(roots) != 2 {
		t.Errorf("workspaces changed: %v", roots)
	}
}

func TestSetHookApprovals_NewFile(t *testing.T) {
	dir := t.TempDir()
	if err := SetHookApprovals(dir, "/w/a", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, configFile)); err == nil {
		t.Error("clearing approvals created config.yaml")
	}
	a := []policy.HookApproval{{Rule: "sha256:1"}}
	if err := SetHookApprovals(dir, "/w/a", a); err != nil {
		t.Fatal(err)
	}
	d, err := policy.LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.HooksApproved["/w/a"], a) {
		t.Errorf("HooksApproved = %+v", d.HooksApproved)
	}
}

func TestSetActionApprovals(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, configFile)
	if err := os.WriteFile(p, []byte("# site config\nworkspaces:\n  - /w/a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hooks := []policy.HookApproval{{Rule: "sha256:h"}}
	actions := []policy.HookApproval{{Rule: "sha256:a", Files: map[string]string{"s.sh": "sha256:f +x"}}}
	if err := SetHookApprovals(dir, "/w/a", hooks); err != nil {
		t.Fatal(err)
	}
	if err := SetActionApprovals(dir, "/w/a", actions); err != nil {
		t.Fatal(err)
	}
	d, err := policy.LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.ActionsApproved["/w/a"], actions) || !reflect.DeepEqual(d.HooksApproved["/w/a"], hooks) {
		t.Errorf("actions=%v hooks=%v", d.ActionsApproved, d.HooksApproved)
	}
	data, _ := os.ReadFile(p)
	if !strings.Contains(string(data), "# site config") {
		t.Errorf("comment lost:\n%s", data)
	}
	if err := SetActionApprovals(dir, "/w/a", nil); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(p); strings.Contains(string(data), "actions_approved") {
		t.Errorf("empty mapping left behind:\n%s", data)
	}
	if d, _ := policy.LoadDefaults(dir); !reflect.DeepEqual(d.HooksApproved["/w/a"], hooks) {
		t.Errorf("hook approvals changed: %v", d.HooksApproved)
	}
}
