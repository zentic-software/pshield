// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func readFile(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWriteFileAtomic_KeepsModeAndReplacesContent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte("old: content that is longer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("new: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p); got != "new: 1\n" {
		t.Errorf("content = %q", got)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600 (the original file's)", fi.Mode().Perm())
	}
	if names := dirNames(t, dir); len(names) != 1 {
		t.Errorf("dir holds %v, want only config.yaml", names)
	}
}

func TestWriteFileAtomic_NewFileGetsPerm(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := WriteFileAtomic(p, []byte("a: 1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("mode = %o, want 640", fi.Mode().Perm())
	}
}

func TestWriteFileAtomic_WritesSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "config.yaml")
	if err := os.WriteFile(target, []byte("old: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A relative link, through a second link, as /etc/alternatives does.
	mid := filepath.Join(dir, "mid.yaml")
	if err := os.Symlink("real/"+"config.yaml", mid); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(mid, link); err != nil {
		t.Fatal(err)
	}

	if err := WriteFileAtomic(link, []byte("new: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{link, mid} {
		fi, err := os.Lstat(l)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s was replaced by a regular file, want the link kept", l)
		}
	}
	if got := readFile(t, target); got != "new: 1\n" {
		t.Errorf("target content = %q", got)
	}
	if names := dirNames(t, realDir); len(names) != 1 {
		t.Errorf("target dir holds %v, want only config.yaml", names)
	}
}

func TestWriteFileAtomic_DanglingSymlinkCreatesTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	link := filepath.Join(dir, "config.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(link, []byte("a: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, target); got != "a: 1\n" {
		t.Errorf("target content = %q", got)
	}
}

// A failed write leaves the original untouched and no temp file behind.
func TestWriteFileAtomic_FailureLeavesOriginal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte("pwd:\n  deny: [/home]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	if err := WriteFileAtomic(p, []byte("new: 1\n"), 0o644); err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if got := readFile(t, p); got != "pwd:\n  deny: [/home]\n" {
		t.Errorf("original changed to %q", got)
	}
}

// When the rename fails, the temp file (written beside the target) is removed.
func TestWriteFileAtomic_FailedRenameRemovesTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	// A non-empty directory in the target's place makes the rename fail after
	// the temp file is written.
	if err := os.MkdirAll(filepath.Join(p, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("a: 1\n"), 0o644); err == nil {
		t.Fatal("rename over a directory succeeded")
	}
	if names := dirNames(t, dir); len(names) != 1 || names[0] != "config.yaml" {
		t.Errorf("dir holds %v, want only config.yaml", names)
	}
}

// A reader racing the writes never sees an empty or partial file, which a
// truncate-then-write would show it.
func TestWriteFileAtomic_ReaderNeverSeesPartialFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	a := bytes.Repeat([]byte("a"), 64<<10)
	b := bytes.Repeat([]byte("b"), 64<<10)
	if err := WriteFileAtomic(p, a, 0o644); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	var readErr error
	bad := -1
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			data, err := os.ReadFile(p)
			if err != nil {
				readErr = err
				return
			}
			if !bytes.Equal(data, a) && !bytes.Equal(data, b) {
				bad = len(data)
				return
			}
		}
	}()
	for i := 0; i < 50; i++ {
		data := a
		if i%2 == 0 {
			data = b
		}
		if err := WriteFileAtomic(p, data, 0o644); err != nil {
			close(done)
			wg.Wait()
			t.Fatal(err)
		}
	}
	close(done)
	wg.Wait()
	if readErr != nil {
		t.Errorf("reader: %v", readErr)
	}
	if bad >= 0 {
		t.Errorf("reader saw a %d-byte partial file", bad)
	}
}
