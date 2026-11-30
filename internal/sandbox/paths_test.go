// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestExpandPath_EnvVar(t *testing.T) {
	t.Setenv("HOME", "/home/testuser")
	got := ExpandPath("$HOME/.npm")
	if got != "/home/testuser/.npm" {
		t.Errorf("ExpandPath = %q, want %q", got, "/home/testuser/.npm")
	}
}

func TestExpandPath_Tilde(t *testing.T) {
	home, _ := os.UserHomeDir()
	got := ExpandPath("~/.npm")
	want := home + "/.npm"
	if got != want {
		t.Errorf("ExpandPath = %q, want %q", got, want)
	}
}

func TestCheckMountDeny_NoDenyPaths(t *testing.T) {
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts("/tmp/myproject"),
			RO: policy.Mounts("/etc/ssl"),
		},
	}
	if err := CheckMountDeny(cfg, Options{}, nil); err != nil {
		t.Errorf("expected no error with empty deny list, got: %v", err)
	}
}

func TestCheckMountDeny_RWMatchesDeny(t *testing.T) {
	t.Setenv("HOME", "/home/testuser")
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts("$HOME"),
		},
	}
	deny := []string{"$HOME"}
	if err := CheckMountDeny(cfg, Options{}, deny); err == nil {
		t.Error("expected error when rw path matches deny entry")
	}
}

func TestCheckMountDeny_ROMatchesDeny(t *testing.T) {
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RO: policy.Mounts("/home"),
		},
	}
	deny := []string{"/home"}
	if err := CheckMountDeny(cfg, Options{}, deny); err == nil {
		t.Error("expected error when ro path matches deny entry")
	}
}

func TestCheckMountDeny_RWAppendMatchesDeny(t *testing.T) {
	cfg := &policy.Config{}
	opts := Options{RWAppend: []string{"/tmp"}}
	deny := []string{"/tmp"}
	if err := CheckMountDeny(cfg, opts, deny); err == nil {
		t.Error("expected error when rw_append path matches deny entry")
	}
}

func TestCheckMountDeny_ROAppendMatchesDeny(t *testing.T) {
	cfg := &policy.Config{}
	opts := Options{ROAppend: []string{"/var/tmp"}}
	deny := []string{"/var/tmp"}
	if err := CheckMountDeny(cfg, opts, deny); err == nil {
		t.Error("expected error when ro_append path matches deny entry")
	}
}

func TestCheckMountDeny_SubpathAllowed(t *testing.T) {
	// $HOME/.npm is a subpath of $HOME (denied), but subpaths are allowed.
	t.Setenv("HOME", "/home/testuser")
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts("$HOME/.npm"),
		},
	}
	deny := []string{"$HOME"}
	if err := CheckMountDeny(cfg, Options{}, deny); err != nil {
		t.Errorf("expected no error for subpath of deny entry, got: %v", err)
	}
}

func TestCheckMountDeny_VarExpansionBothSides(t *testing.T) {
	// Deny uses $HOME, mount uses the literal expanded path — still caught.
	t.Setenv("HOME", "/home/testuser")
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts("/home/testuser"),
		},
	}
	deny := []string{"$HOME"}
	if err := CheckMountDeny(cfg, Options{}, deny); err == nil {
		t.Error("expected error when literal path matches expanded deny entry")
	}
}

func TestCheckMountDeny_NoMatchAllowed(t *testing.T) {
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts("/home/testuser/projects"),
			RO: policy.Mounts("/etc/ssl/certs"),
		},
	}
	deny := []string{"/home/testuser", "/tmp", "/var/tmp"}
	if err := CheckMountDeny(cfg, Options{}, deny); err != nil {
		t.Errorf("expected no error for non-matching paths, got: %v", err)
	}
}
