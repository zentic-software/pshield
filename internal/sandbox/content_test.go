// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

var proxyParams = policy.ContentParams{Proxy: true, BridgeBinary: "/usr/local/bin/pshield-bridge", ProxyPort: "3128"}

func notMounted(string) bool { return false }

func contentMount(sandbox, mode, content, host string) policy.Mount {
	if host == "" && mode != policy.ContentReplace {
		host = sandbox
	}
	return policy.Mount{Host: host, Sandbox: sandbox, IsContent: true, Mode: mode, Content: content}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRenderContentMounts_Modes(t *testing.T) {
	src := filepath.Join(t.TempDir(), "ssh_config")
	if err := os.WriteFile(src, []byte("Include /etc/ssh/ssh_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	block := "Host * !localhost\n    ProxyCommand {{ connect }} %h %p\nMatch all"
	entries := []policy.Mount{
		contentMount(src, policy.ContentPrepend, block, ""),
		contentMount("/etc/b", policy.ContentAppend, "tail\n", src),
		contentMount("/etc/c", policy.ContentReplace, "only {{ proxy_port }}\n", ""),
		contentMount("/etc/d", policy.ContentPrepend, "head\n", filepath.Join(t.TempDir(), "missing")),
	}
	dir := filepath.Join(t.TempDir(), "files")
	files, notes, err := RenderContentMounts(entries, dir, proxyParams, notMounted)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 || len(files) != 4 {
		t.Fatalf("files=%v notes=%v", files, notes)
	}
	want := []string{
		"Host * !localhost\n    ProxyCommand /usr/local/bin/pshield-bridge connect %h %p\nMatch all\nInclude /etc/ssh/ssh_config.d/*.conf\n",
		"Include /etc/ssh/ssh_config.d/*.conf\ntail\n",
		"only 3128\n",
		"head\n", // a missing host file counts as empty
	}
	for i, f := range files {
		if f.Sandbox != expandMountPath(entries[i].Sandbox) {
			t.Errorf("files[%d].Sandbox = %q", i, f.Sandbox)
		}
		if got := readFile(t, f.Host); got != want[i] {
			t.Errorf("files[%d] = %q, want %q", i, got, want[i])
		}
		if info, _ := os.Stat(f.Host); info.Mode().Perm()&0o222 != 0 {
			t.Errorf("files[%d] mode = %v, want read-only", i, info.Mode().Perm())
		}
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, want 0700", info.Mode().Perm())
	}
	// The host file is never modified.
	if got := readFile(t, src); got != "Include /etc/ssh/ssh_config.d/*.conf\n" {
		t.Errorf("host file changed: %q", got)
	}
}

func TestRenderContentMounts_SkipsWithoutProxy(t *testing.T) {
	entries := []policy.Mount{
		contentMount("/etc/a", policy.ContentReplace, "{{ connect }}", ""),
		contentMount("/etc/b", policy.ContentReplace, "static", ""),
	}
	p := proxyParams
	p.Proxy = false
	files, notes, err := RenderContentMounts(entries, t.TempDir(), p, notMounted)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Sandbox != "/etc/b" {
		t.Errorf("files = %v, want only the static entry", files)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "/etc/a skipped") {
		t.Errorf("notes = %v", notes)
	}
}

// bwrap cannot create a mount point inside a read-only host bind, so a
// missing destination under a mounted directory is skipped with a note.
func TestRenderContentMounts_SkipsUncreatableMountPoint(t *testing.T) {
	parent := t.TempDir()
	missing := filepath.Join(parent, "nope.conf")
	mounted := func(p string) bool { return p == parent }
	files, notes, err := RenderContentMounts([]policy.Mount{contentMount(missing, policy.ContentReplace, "x", "")},
		t.TempDir(), proxyParams, mounted)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "cannot be created") {
		t.Errorf("files=%v notes=%v", files, notes)
	}
	// Under an unmounted directory bwrap creates it on the tmpfs root.
	files, _, _ = RenderContentMounts([]policy.Mount{contentMount(missing, policy.ContentReplace, "x", "")},
		t.TempDir(), proxyParams, notMounted)
	if len(files) != 1 {
		t.Errorf("files = %v, want the entry rendered", files)
	}
}

func TestRenderContentMounts_Limits(t *testing.T) {
	big := strings.Repeat("x", MaxContentBytes+1)
	if _, _, err := RenderContentMounts([]policy.Mount{contentMount("/etc/a", policy.ContentReplace, big, "")},
		t.TempDir(), proxyParams, notMounted); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("err = %v, want a size error", err)
	}
	if _, _, err := RenderContentMounts([]policy.Mount{contentMount("relative/a", policy.ContentReplace, "x", "")},
		t.TempDir(), proxyParams, notMounted); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("err = %v, want an absolute-path error", err)
	}
}

func TestSplitContentMounts(t *testing.T) {
	c := contentMount("/etc/a", policy.ContentReplace, "x", "")
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: append(policy.Mounts("/usr"), c)}}
	got := SplitContentMounts(cfg)
	if len(got) != 1 || got[0] != c {
		t.Errorf("split = %v", got)
	}
	if len(cfg.Filesystem.RO) != 1 || cfg.Filesystem.RO[0].Host != "/usr" {
		t.Errorf("remaining ro = %v", cfg.Filesystem.RO)
	}
}

// prepend/append copy a host file into the sandbox, so it is subject to the
// same deny and runtime-dir checks as a ro mount of that file.
func TestContentSourceConfig_DenyChecked(t *testing.T) {
	home := t.TempDir()
	secret := filepath.Join(home, "secret.conf")
	os.WriteFile(secret, []byte("s"), 0o600) //nolint:errcheck
	entries := []policy.Mount{
		contentMount("/etc/x", policy.ContentAppend, "x", secret),
		contentMount("/etc/y", policy.ContentReplace, "y", ""),
	}
	src := ContentSourceConfig(entries)
	if len(src.Filesystem.RO) != 1 || src.Filesystem.RO[0].Host != secret {
		t.Fatalf("sources = %v, want only the append source", src.Filesystem.RO)
	}
	if err := CheckMountDeny(src, Options{}, []string{secret}); err == nil {
		t.Error("a denied prepend/append source was not refused")
	}
}
