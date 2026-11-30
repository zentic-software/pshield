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

// realTempDir returns t.TempDir() with symlinks resolved, so tests that
// compare resolved paths are not thrown off by a symlinked $TMPDIR.
func realTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckMountDeny_DotDotCannotDodgeExactDeny(t *testing.T) {
	for _, mount := range []string{
		"/home/user/projects/app/../..",
		"/home/user/./",
		"/home/user/",
		"/home//user",
	} {
		cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RW: policy.Mounts(mount)}}
		if err := CheckMountDeny(cfg, Options{}, []string{"/home/user"}); err == nil {
			t.Errorf("mount %q resolves to the denied /home/user but was allowed", mount)
		}
	}
}

func TestCheckMountDeny_DotDotInAppendLists(t *testing.T) {
	opts := Options{ROAppend: []string{"/home/user/x/.."}}
	if err := CheckMountDeny(&policy.Config{}, opts, []string{"/home/user"}); err == nil {
		t.Error("ro_append entry resolving to a denied path was allowed")
	}
}

func TestCheckMountDeny_GlobMountCheckedPerMatch(t *testing.T) {
	base := realTempDir(t)
	mkdirs(t, filepath.Join(base, "ok"), filepath.Join(base, "secret"))
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(base + "/*")}}

	if err := CheckMountDeny(cfg, Options{}, []string{filepath.Join(base, "secret")}); err == nil {
		t.Error("glob mount expanding to a denied directory was allowed")
	}
	if err := CheckMountDeny(cfg, Options{}, []string{filepath.Join(base, "other")}); err != nil {
		t.Errorf("glob mount with no denied match should pass, got %v", err)
	}
}

func TestCheckMountDeny_SymlinkToDeniedDir(t *testing.T) {
	base := realTempDir(t)
	denied := filepath.Join(base, "denied")
	mkdirs(t, denied)
	link := filepath.Join(base, "innocent")
	if err := os.Symlink(denied, link); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(link)}}

	err := CheckMountDeny(cfg, Options{}, []string{denied})
	if err == nil {
		t.Fatal("symlink to a denied directory was allowed")
	}
	if !strings.Contains(err.Error(), "resolves to") {
		t.Errorf("error should show the resolved path, got: %v", err)
	}
}

func TestCheckMountDeny_MissingPathUnderSymlinkedParent(t *testing.T) {
	// An rw mount that does not exist yet would be created (MkdirAll) by
	// following the symlinked parent, so it must be checked where it lands.
	base := realTempDir(t)
	real := filepath.Join(base, "real")
	mkdirs(t, real)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RW: policy.Mounts(link + "/new/sub")}}

	if err := CheckMountDeny(cfg, Options{}, []string{real + "/**"}); err == nil {
		t.Error("not-yet-existing path under a symlink into a denied tree was allowed")
	}
}

func TestCheckMountDeny_RelativeMountResolvedAgainstCwd(t *testing.T) {
	base := realTempDir(t)
	sub := filepath.Join(base, "sub")
	mkdirs(t, sub)
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })

	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RW: policy.Mounts("..")}}
	if err := CheckMountDeny(cfg, Options{}, []string{base}); err == nil {
		t.Error(`relative mount ".." resolving to a denied directory was allowed`)
	}
}

func TestCheckMountDeny_LegitimateMountsStillAllowed(t *testing.T) {
	// Exact-match deny of $HOME must keep allowing projects beneath it, even
	// when written with redundant segments.
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: policy.Mounts("/home/user/proj/./src/..", "/home/user/proj/"),
		RO: policy.Mounts("/usr"),
	}}
	if err := CheckMountDeny(cfg, Options{}, []string{"/home/user"}); err != nil {
		t.Errorf("subpath of an exact-match deny should be allowed, got %v", err)
	}
}

func TestBuildBwrapArgs_MountsCleanedPath(t *testing.T) {
	// CheckMountDeny inspects the cleaned path, so the cleaned path must be
	// what bwrap is given — not the raw string with ".." in it.
	base := realTempDir(t)
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: policy.Mounts(base + "/a/../b"),
	}}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/true", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	want := "--bind " + base + "/b " + base + "/b"
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args:\n%s", want, joined)
	}
	if strings.Contains(joined, "/a/../b") {
		t.Errorf("uncleaned path leaked into bwrap args:\n%s", joined)
	}
}
