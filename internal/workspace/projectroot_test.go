// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestResolveProjectRoot_AllMountLists(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `append:
  filesystem:
    rw:
      - "{project_root}/../.git/modules/app"
      - host: "{project_root}/creds"
        sandbox: "$HOME/.creds"
    dev_bind:
      - "{project_root}/dev"
overwrite:
  filesystem:
    ro:
      - "{project_root}"
`)
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	// LoadConfig keeps the file's own spelling (mount list shows it as
	// written); resolution is an explicit step.
	if got := cfg.Append.Filesystem.RW[0].Host; got != "{project_root}/../.git/modules/app" {
		t.Fatalf("LoadConfig should not resolve the token, got %q", got)
	}

	cfg.ResolveProjectRoot(root)

	want := []policy.Mount{
		{Host: root + "/../.git/modules/app", Sandbox: root + "/../.git/modules/app"},
		{Host: root + "/creds", Sandbox: "$HOME/.creds"},
	}
	if !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
	if got := cfg.Append.Filesystem.DevBind; !reflect.DeepEqual(got, policy.Mounts(root+"/dev")) {
		t.Errorf("append.filesystem.dev_bind = %v", got)
	}
	// A same-path mount inside the project is marked for the launcher to open
	// without following symlinks; one that leaves it (..) or a remap is not.
	wantRO := policy.Mounts(root)
	wantRO[0].ProjectBase = root
	if got := cfg.Overwrite.Filesystem.RO; !reflect.DeepEqual(got, wantRO) {
		t.Errorf("overwrite.filesystem.ro = %v", got)
	}
	// A same-path entry must stay same-path after substitution.
	if cfg.Append.Filesystem.RW[0].IsRemap() {
		t.Error("same-path {project_root} entry became a remap")
	}
}

func TestCheckFilesystemMounts_RejectsProjectRootPshield(t *testing.T) {
	root := "/home/user/project"
	for _, p := range []string{"{project_root}/.pshield", "{project_root}/sub/../.pshield/config.yaml"} {
		cfg := Config{Append: Section{Filesystem: FilesystemOverride{RW: policy.Mounts(p)}}}
		if err := cfg.CheckFilesystemMounts(root, identity); err == nil {
			t.Errorf("%q: expected .pshield guard rejection", p)
		}
	}
}

func TestAppendMounts_RejectsProjectRootPshieldBeforeWriting(t *testing.T) {
	root := t.TempDir()
	if _, err := AppendMounts(root, "", "rw", []string{"{project_root}/.pshield"}, identity); err == nil ||
		!strings.Contains(err.Error(), ConfigDir) {
		t.Fatalf("expected .pshield guard error, got %v", err)
	}
}

func TestAppendMounts_KeepsProjectRootVerbatim(t *testing.T) {
	root := t.TempDir()
	if _, err := AppendMounts(root, "", "rw", []string{"{project_root}/../shared"}, identity); err != nil {
		t.Fatal(err)
	}
	if out := readWSConfig(t, root); !strings.Contains(out, "{project_root}/../shared") {
		t.Errorf("token form should be written as given:\n%s", out)
	}
}

func TestAppendMounts_ProjectRootAndAbsoluteAreTheSameEntry(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(filepath.Dir(root), "shared")
	if _, err := AppendMounts(root, "", "rw", []string{"{project_root}/../shared"}, identity); err != nil {
		t.Fatal(err)
	}
	added, err := donePaths(AppendMounts(root, "", "rw", []string{abs}, identity))
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Errorf("absolute form of an existing {project_root} entry was added again: %v", added)
	}
}

func TestRemoveMounts_MatchesEitherSpelling(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `append:
  filesystem:
    rw:
      - "{project_root}/../shared"
      - `+root+`/build
`)
	removed, err := donePaths(RemoveMounts(root, "", "rw", []string{
		filepath.Join(filepath.Dir(root), "shared"), // absolute form of a token entry
		"{project_root}/build",                      // token form of an absolute entry
	}, identity))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"{project_root}/../shared", root + "/build"}
	if !reflect.DeepEqual(removed, want) {
		t.Errorf("removed = %v, want %v (reported as written in the file)", removed, want)
	}
}
