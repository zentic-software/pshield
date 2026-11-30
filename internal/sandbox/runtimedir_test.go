// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

// runtimeFixture lays out a fake $XDG_RUNTIME_DIR with pshield's runtime
// directory and a sibling app directory, and points the env var at it.
func runtimeFixture(t *testing.T) (runtimeDir, pshieldDir string) {
	t.Helper()
	runtimeDir = realTempDir(t)
	pshieldDir = filepath.Join(runtimeDir, "pshield")
	mkdirs(t, filepath.Join(pshieldDir, "tokens"), filepath.Join(runtimeDir, "agent", "state"))
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	return runtimeDir, pshieldDir
}

func TestCheckMountRuntimeDir_RefusesExposingMounts(t *testing.T) {
	runtimeDir, pshieldDir := runtimeFixture(t)
	link := filepath.Join(realTempDir(t), "rt")
	if err := os.Symlink(runtimeDir, link); err != nil {
		t.Fatal(err)
	}
	cases := map[string]*policy.Config{
		"ro runtime dir":         {Filesystem: policy.FilesystemConfig{RO: policy.Mounts("$XDG_RUNTIME_DIR")}},
		"rw runtime dir":         {Filesystem: policy.FilesystemConfig{RW: policy.Mounts("$XDG_RUNTIME_DIR/")}},
		"ro parent of runtime":   {Filesystem: policy.FilesystemConfig{RO: policy.Mounts(filepath.Dir(runtimeDir))}},
		"ro root":                {Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/")}},
		"ro pshield dir":         {Filesystem: policy.FilesystemConfig{RO: policy.Mounts(pshieldDir)}},
		"ro inside pshield dir":  {Filesystem: policy.FilesystemConfig{RO: policy.Mounts("$XDG_RUNTIME_DIR/pshield/tokens")}},
		"dev_bind runtime dir":   {Filesystem: policy.FilesystemConfig{DevBind: policy.Mounts(runtimeDir)}},
		"glob matching pshield":  {Filesystem: policy.FilesystemConfig{RO: policy.Mounts("$XDG_RUNTIME_DIR/p*")}},
		"dotdot back to runtime": {Filesystem: policy.FilesystemConfig{RO: policy.Mounts("$XDG_RUNTIME_DIR/agent/..")}},
		"symlink to runtime dir": {Filesystem: policy.FilesystemConfig{RO: policy.Mounts(link)}},
		"remap of runtime dir": {Filesystem: policy.FilesystemConfig{RO: []policy.Mount{
			{Host: "$XDG_RUNTIME_DIR", Sandbox: "/elsewhere"},
		}}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			err := CheckMountRuntimeDir(cfg, Options{}, pshieldDir)
			if err == nil || !strings.Contains(err.Error(), "runtime directory") {
				t.Errorf("want runtime-directory error, got %v", err)
			}
		})
	}
}

func TestCheckMountRuntimeDir_RefusesAppendLists(t *testing.T) {
	_, pshieldDir := runtimeFixture(t)
	for name, opts := range map[string]Options{
		"ro_append": {ROAppend: []string{"$XDG_RUNTIME_DIR"}},
		"rw_append": {RWAppend: []string{"$XDG_RUNTIME_DIR/pshield"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := CheckMountRuntimeDir(&policy.Config{}, opts, pshieldDir); err == nil {
				t.Error("append mount exposing pshield's runtime directory was allowed")
			}
		})
	}
}

func TestCheckMountRuntimeDir_SymlinkedRuntimeDir(t *testing.T) {
	// $XDG_RUNTIME_DIR itself is a symlink: a mount of the real directory
	// must still be caught.
	runtimeDir, _ := runtimeFixture(t)
	link := filepath.Join(realTempDir(t), "rt")
	if err := os.Symlink(runtimeDir, link); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(runtimeDir)}}
	if err := CheckMountRuntimeDir(cfg, Options{}, filepath.Join(link, "pshield")); err == nil {
		t.Error("mount of the real runtime dir behind a symlinked $XDG_RUNTIME_DIR was allowed")
	}
}

func TestCheckMountRuntimeDir_AllowsSiblings(t *testing.T) {
	_, pshieldDir := runtimeFixture(t)
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: policy.Mounts("$XDG_RUNTIME_DIR/agent/state", "$XDG_RUNTIME_DIR/pshield-other"),
		RO: policy.Mounts("$XDG_RUNTIME_DIR/agent", "/usr"),
	}}
	opts := Options{ROAppend: []string{"/etc"}}
	if err := CheckMountRuntimeDir(cfg, opts, pshieldDir); err != nil {
		t.Errorf("sibling of pshield's runtime directory should be allowed, got %v", err)
	}
}
