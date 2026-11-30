// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func fdPath(t *testing.T, f *os.File) string {
	t.Helper()
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The descriptor names the directory itself, created where missing.
func TestOpenProjectPath_CreatesAndOpens(t *testing.T) {
	base := t.TempDir()
	f, err := OpenProjectPath(base, ".pshield-local/bin", true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := fdPath(t, f); got != filepath.Join(base, ".pshield-local/bin") {
		t.Errorf("fd points at %q", got)
	}
	if _, err := OpenProjectPath(base, "missing", false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing without create: err = %v", err)
	}
}

// A symlink anywhere below the base is refused, created or not: a sandbox can
// write the project and must not choose what a later run mounts. A link above
// the base is the caller's to trust.
func TestOpenProjectPath_RefusesSymlinks(t *testing.T) {
	outside := t.TempDir() // stands for ~/.local/bin
	for _, tc := range []struct{ name, link, rel string }{
		{"last", ".pshield-local", ".pshield-local"},
		{"middle", ".pshield-local", ".pshield-local/bin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Symlink(outside, filepath.Join(base, tc.link)); err != nil {
				t.Fatal(err)
			}
			for _, create := range []bool{true, false} {
				f, err := OpenProjectPath(base, tc.rel, create)
				if err == nil {
					f.Close()
					t.Fatalf("create=%v: opened %q through a symlink", create, tc.rel)
				}
				if !strings.Contains(err.Error(), "symlink") {
					t.Errorf("create=%v: err = %v", create, err)
				}
			}
			if entries, _ := os.ReadDir(outside); len(entries) != 0 {
				t.Errorf("created %v in the link's target", entries)
			}
		})
	}

	// The base itself may be reached through a link (a /home -> /var/home
	// host, a registration made before workspace add stored real paths).
	real := t.TempDir()
	linked := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(real, linked); err != nil {
		t.Fatal(err)
	}
	f, err := OpenProjectPath(linked, "x", true)
	if err != nil {
		t.Fatalf("link above the base: %v", err)
	}
	f.Close()
}

// A dangling link is refused too, rather than letting mkdir follow it.
func TestOpenProjectPath_RefusesDanglingSymlink(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(t.TempDir(), "would-be-created")
	if err := os.Symlink(target, filepath.Join(base, ".pshield-local")); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenProjectPath(base, ".pshield-local", true); err == nil {
		f.Close()
		t.Fatal("opened a dangling symlink")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("created the link's target: %v", err)
	}
}

func TestDropCoveredProjectMounts(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	project := func(rel string) policy.Mount {
		p := filepath.Join(root, rel)
		return policy.Mount{Host: p, Sandbox: p, ProjectBase: root, ProjectRel: rel}
	}
	// Started at the root: .pshield-local is inside the rw working directory.
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: append(policy.Mounts(root), project(".pshield-local")),
		RO: []policy.Mount{project("vendor")},
	}}
	DropCoveredProjectMounts(cfg)
	if len(cfg.Filesystem.RW) != 1 || len(cfg.Filesystem.RO) != 1 {
		t.Errorf("at the root: rw %v ro %v (the rw one is covered, an ro one is never dropped)", cfg.Filesystem.RW, cfg.Filesystem.RO)
	}
	// Started in a subfolder: it is not covered and keeps its own mount.
	cfg.Filesystem.RW = append(policy.Mounts(sub), project(".pshield-local"))
	DropCoveredProjectMounts(cfg)
	if len(cfg.Filesystem.RW) != 2 {
		t.Errorf("in a subfolder: rw %v", cfg.Filesystem.RW)
	}
}

func TestOpenProjectMounts_BindsByFD(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, ".pshield-local")
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: p, Sandbox: p, ProjectBase: root, ProjectRel: ".pshield-local"}},
		RO: []policy.Mount{{Host: root + "/missing", Sandbox: root + "/missing", ProjectBase: root, ProjectRel: "missing"}},
	}}
	files, set, err := OpenProjectMounts(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer files[0].Close()
	if len(files) != 1 || len(set) != 1 || len(cfg.Filesystem.RO) != 0 {
		t.Fatalf("files %d set %d ro %v: the missing ro path is dropped", len(files), len(set), cfg.Filesystem.RO)
	}
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		t.Fatalf("rw project path not created: %v", err)
	}
	set[0](7)
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(args, "--bind-fd")
	if i < 0 || args[i+1] != "7" || args[i+2] != p {
		t.Errorf("args %v: want --bind-fd 7 %s", args, p)
	}
	if slices.Contains(args, "--bind") && args[slices.Index(args, "--bind")+1] == p {
		t.Error("the project path is also bound by path")
	}
}
