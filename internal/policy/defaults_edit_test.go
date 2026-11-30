// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendROMount_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/pki/ca-trust" {
		t.Errorf("ro_append = %v, want [\"/etc/pki/ca-trust\"]", d.Filesystem.ROAppend)
	}
}

func TestAppendRWMount_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	if err := AppendRWMount(dir, "/tmp/shared"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.RWAppend) != 1 || d.Filesystem.RWAppend[0] != "/tmp/shared" {
		t.Errorf("rw_append = %v, want [\"/tmp/shared\"]", d.Filesystem.RWAppend)
	}
}

func TestAppendROMount_Idempotent(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 1 {
		t.Errorf("expected 1 entry after idempotent appends, got %d: %v", len(d.Filesystem.ROAppend), d.Filesystem.ROAppend)
	}
}

func TestAppendROMount_MultipleEntries(t *testing.T) {
	dir := t.TempDir()
	paths := []string{"/etc/pki/ca-trust", "/etc/ssl/certs", "/usr/local/share/ca-certs"}
	for _, p := range paths {
		if err := AppendROMount(dir, p); err != nil {
			t.Fatalf("AppendROMount(%q): %v", p, err)
		}
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != len(paths) {
		t.Errorf("ro_append = %v, want %v", d.Filesystem.ROAppend, paths)
	}
	for i, want := range paths {
		if d.Filesystem.ROAppend[i] != want {
			t.Errorf("ro_append[%d] = %q, want %q", i, d.Filesystem.ROAppend[i], want)
		}
	}
}

func TestAppendROMount_PreservesExistingContent(t *testing.T) {
	dir := t.TempDir()
	// Write a config.yaml with proxy settings and a comment.
	initial := `proxy:
  # corporate proxy
  socks5_proxy: "socks5://proxy.corp:1080"
  no_proxy: "localhost"
debug: false
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Proxy.Socks5Proxy != "socks5://proxy.corp:1080" {
		t.Errorf("proxy settings lost after AppendROMount; socks5_proxy = %q", d.Proxy.Socks5Proxy)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/pki/ca-trust" {
		t.Errorf("ro_append = %v, want [\"/etc/pki/ca-trust\"]", d.Filesystem.ROAppend)
	}
}

func TestAppendROMount_PreservesExistingROAppend(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
filesystem:
  ro_append:
    - "/etc/ssl/certs"
`)
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 2 {
		t.Errorf("ro_append = %v, want 2 entries", d.Filesystem.ROAppend)
	}
}

func TestRemoveROMount_RemovesEntry(t *testing.T) {
	dir := t.TempDir()
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	if err := AppendROMount(dir, "/etc/ssl/certs"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/ssl/certs" {
		t.Errorf("ro_append = %v, want [\"/etc/ssl/certs\"]", d.Filesystem.ROAppend)
	}
}

func TestRemoveROMount_Idempotent(t *testing.T) {
	dir := t.TempDir()
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := RemoveROMount(dir, "/etc/pki/ca-trust"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 0 {
		t.Errorf("ro_append = %v, want empty", d.Filesystem.ROAppend)
	}
}

func TestRemoveROMount_MissingFile_NoError(t *testing.T) {
	dir := t.TempDir()
	if err := RemoveROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Errorf("RemoveROMount on missing file should be a no-op, got: %v", err)
	}
}

func TestRemoveRWMount_RemovesEntry(t *testing.T) {
	dir := t.TempDir()
	if err := AppendRWMount(dir, "/tmp/shared"); err != nil {
		t.Fatal(err)
	}
	if err := AppendRWMount(dir, "/tmp/other"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRWMount(dir, "/tmp/shared"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.RWAppend) != 1 || d.Filesystem.RWAppend[0] != "/tmp/other" {
		t.Errorf("rw_append = %v, want [\"/tmp/other\"]", d.Filesystem.RWAppend)
	}
}

func TestAppendROMount_DoesNotAffectRWAppend(t *testing.T) {
	dir := t.TempDir()
	if err := AppendRWMount(dir, "/tmp/shared"); err != nil {
		t.Fatal(err)
	}
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.RWAppend) != 1 || d.Filesystem.RWAppend[0] != "/tmp/shared" {
		t.Errorf("rw_append should be unaffected; got %v", d.Filesystem.RWAppend)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/pki/ca-trust" {
		t.Errorf("ro_append = %v, want [\"/etc/pki/ca-trust\"]", d.Filesystem.ROAppend)
	}
}

// yaml.v3 parses a comments-only config.yaml as an empty document and drops
// the comments; the first edit must keep them.
func TestAppendROMount_CommentOnlyFileKeepsComments(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	const comments = "# Site-wide pshield configuration.\n#\n# filesystem:\n#   ro_append: [/etc/pki/ca-trust]\n"
	if err := os.WriteFile(p, []byte(comments), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AppendROMount(dir, "/etc/pki/ca-trust"); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), comments) {
		t.Errorf("comments lost:\n%s", out)
	}
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/pki/ca-trust" {
		t.Errorf("ro_append = %v, want [\"/etc/pki/ca-trust\"]", d.Filesystem.ROAppend)
	}
}
