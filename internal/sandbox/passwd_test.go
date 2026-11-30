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

func TestRenderPasswd_IncludesUserRootNobody(t *testing.T) {
	got := RenderPasswd(UserIdentity{
		UID: 1000, GID: 1000, Username: "alice",
		Home: "/home/alice", Shell: "/bin/bash", Group: "alice",
	})
	for _, want := range []string{
		"root:x:0:0:root:/root:/bin/sh\n",
		"alice:x:1000:1000:alice:/home/alice:/bin/bash\n",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderPasswd missing line %q\ngot:\n%s", want, got)
		}
	}
}

func TestRenderPasswd_RootUidNoDuplicate(t *testing.T) {
	got := RenderPasswd(UserIdentity{UID: 0, GID: 0, Username: "root", Home: "/root", Shell: "/bin/sh"})
	if strings.Count(got, "root:x:0:0:") != 1 {
		t.Errorf("uid 0 should not produce a duplicate root line:\n%s", got)
	}
}

func TestRenderGroup_IncludesPrimaryGroup(t *testing.T) {
	got := RenderGroup(UserIdentity{GID: 1000, Group: "alice"})
	for _, want := range []string{"root:x:0:\n", "alice:x:1000:\n", "nobody:x:65534:\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderGroup missing %q\ngot:\n%s", want, got)
		}
	}
}

func TestWriteIdentityFiles_RoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	id := UserIdentity{UID: 1000, GID: 1000, Username: "alice", Home: "/home/alice", Shell: "/bin/bash", Group: "alice"}
	pw, gr, err := WriteIdentityFiles(dir, id)
	if err != nil {
		t.Fatalf("WriteIdentityFiles: %v", err)
	}
	if pw != filepath.Join(dir, "passwd") || gr != filepath.Join(dir, "group") {
		t.Errorf("unexpected paths: %s %s", pw, gr)
	}
	data, err := os.ReadFile(pw)
	if err != nil || !strings.Contains(string(data), "alice:x:1000:1000") {
		t.Errorf("passwd content: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(gr); err != nil || !strings.Contains(string(data), "alice:x:1000:") {
		t.Errorf("group content: data=%q err=%v", data, err)
	}
}

func TestPathAlreadyMounted(t *testing.T) {
	cases := []struct {
		name   string
		cfg    *policy.Config
		opts   Options
		target string
		want   bool
	}{
		{"no mounts", &policy.Config{}, Options{}, "/etc/passwd", false},
		{"exact ro mount", &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/etc/passwd")}}, Options{}, "/etc/passwd", true},
		{"parent /etc mounted", &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/etc")}}, Options{}, "/etc/passwd", true},
		{"rw mount of file", &policy.Config{Filesystem: policy.FilesystemConfig{RW: policy.Mounts("/etc/passwd")}}, Options{}, "/etc/passwd", true},
		{"unrelated mount", &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/usr/lib")}}, Options{}, "/etc/passwd", false},
		{"via ro_append", &policy.Config{}, Options{ROAppend: []string{"/etc/passwd"}}, "/etc/passwd", true},
		{"sibling not matched", &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/etc/passwd-backup")}}, Options{}, "/etc/passwd", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathAlreadyMounted(tc.cfg, tc.opts, tc.target); got != tc.want {
				t.Errorf("pathAlreadyMounted = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuildBwrapArgs_BindsSyntheticPasswd(t *testing.T) {
	cfg := &policy.Config{}
	opts := Options{PasswdFile: "/run/u/run/passwd", GroupFile: "/run/u/run/group", TokenFD: 3}
	// The bind only renders if the host file exists (appendROBindIfExists).
	dir := t.TempDir()
	pw := filepath.Join(dir, "p")
	gr := filepath.Join(dir, "g")
	if err := os.WriteFile(pw, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gr, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts.PasswdFile, opts.GroupFile = pw, gr

	args, err := BuildBwrapArgs(cfg, opts, "/bin/true", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--ro-bind "+pw+" /etc/passwd") {
		t.Errorf("expected synthetic passwd bind, got:\n%s", joined)
	}
	if !strings.Contains(joined, "--ro-bind "+gr+" /etc/group") {
		t.Errorf("expected synthetic group bind, got:\n%s", joined)
	}
}

func TestBuildBwrapArgs_SkipsSyntheticPasswdWhenToolMountsReal(t *testing.T) {
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts("/etc/passwd")}}
	opts := Options{PasswdFile: "/run/u/run/passwd", GroupFile: "/run/u/run/group", TokenFD: 3}
	args, err := BuildBwrapArgs(cfg, opts, "/bin/true", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	if strings.Contains(strings.Join(args, " "), "/run/u/run/passwd") {
		t.Errorf("synthetic passwd should be skipped when the tool mounts a real /etc/passwd:\n%s", strings.Join(args, " "))
	}
}
