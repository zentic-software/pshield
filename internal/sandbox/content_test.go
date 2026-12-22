// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

var proxyParams = policy.ContentParams{Proxy: true, BridgeBinary: "/usr/local/bin/pshield-bridge", ProxyPort: "3128"}

func notMounted(string) bool { return false }

func noWritable(string) (string, bool) { return "", false }

// writableAt reports root as the writable mount for every path under it.
func writableAt(root string) func(string) (string, bool) {
	return func(p string) (string, bool) {
		if p == root || strings.HasPrefix(p, root+"/") {
			return root, true
		}
		return "", false
	}
}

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
	files, notes, err := RenderContentMounts(entries, dir, proxyParams, notMounted, noWritable)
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
	files, notes, err := RenderContentMounts(entries, t.TempDir(), p, notMounted, noWritable)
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
		t.TempDir(), proxyParams, mounted, noWritable)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "cannot be created") {
		t.Errorf("files=%v notes=%v", files, notes)
	}
	// Under an unmounted directory bwrap creates it on the tmpfs root.
	files, _, _ = RenderContentMounts([]policy.Mount{contentMount(missing, policy.ContentReplace, "x", "")},
		t.TempDir(), proxyParams, notMounted, noWritable)
	if len(files) != 1 {
		t.Errorf("files = %v, want the entry rendered", files)
	}
}

func TestRenderContentMounts_Limits(t *testing.T) {
	big := strings.Repeat("x", MaxContentBytes+1)
	if _, _, err := RenderContentMounts([]policy.Mount{contentMount("/etc/a", policy.ContentReplace, big, "")},
		t.TempDir(), proxyParams, notMounted, noWritable); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("err = %v, want a size error", err)
	}
	if _, _, err := RenderContentMounts([]policy.Mount{contentMount("relative/a", policy.ContentReplace, "x", "")},
		t.TempDir(), proxyParams, notMounted, noWritable); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("err = %v, want an absolute-path error", err)
	}
}

// if_exists skips an entry whose host file is missing, without a note, and
// renders it as usual when the file is there.
func TestRenderContentMounts_IfExists(t *testing.T) {
	home := t.TempDir()
	env := filepath.Join(home, ".env")
	m := contentMount(env, policy.ContentAppend, "HTTPS_PROXY={{ proxy_url }}\n", "")
	m.IfExists = true
	// The directory is mounted from the host, which alone would add a note.
	mounted := func(p string) bool { return p == home }
	files, notes, err := RenderContentMounts([]policy.Mount{m}, t.TempDir(), proxyParams, mounted, writableAt(home))
	if err != nil || len(files) != 0 || len(notes) != 0 {
		t.Fatalf("missing: files=%v notes=%v err=%v, want it skipped silently", files, notes, err)
	}
	// Also in a run without the proxy, whose functions would add a note.
	noProxy := proxyParams
	noProxy.Proxy = false
	files, notes, err = RenderContentMounts([]policy.Mount{m}, t.TempDir(), noProxy, mounted, writableAt(home))
	if err != nil || len(files) != 0 || len(notes) != 0 {
		t.Fatalf("missing, no proxy: files=%v notes=%v err=%v, want it skipped silently", files, notes, err)
	}
	if err := os.WriteFile(env, []byte("HTTPS_PROXY=http://192.0.2.1:8888"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, notes, err = RenderContentMounts([]policy.Mount{m}, t.TempDir(), proxyParams, mounted, writableAt(home))
	if err != nil || len(files) != 1 || len(notes) != 0 {
		t.Fatalf("present: files=%v notes=%v err=%v", files, notes, err)
	}
	want := "HTTPS_PROXY=http://192.0.2.1:8888\nHTTPS_PROXY=http://127.0.0.1:3128\n"
	if got := readFile(t, files[0].Host); got != want {
		t.Errorf("rendered %q, want %q", got, want)
	}
}

// TestSec_ContentSourceNoSymlinkInWritableMount: a sandbox can write the
// directory an append source lies in, so it could replace the file (or a
// directory on the way) with a link to a host file it cannot see, which the
// next launch would copy into the sandbox. Such a source is never read
// through a symlink, and a FIFO there cannot hang the launch.
func TestSec_ContentSourceNoSymlinkInWritableMount(t *testing.T) {
	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "id_ed25519")
	if err := os.WriteFile(secret, []byte("PRIVATE KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.Symlink(secret, filepath.Join(home, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretDir, filepath.Join(home, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(home, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".env", "sub/id_ed25519", "fifo"} {
		for _, ifExists := range []bool{false, true} {
			m := contentMount("/etc/x", policy.ContentAppend, "tail\n", filepath.Join(home, name))
			m.IfExists = ifExists
			files, _, err := RenderContentMounts([]policy.Mount{m}, t.TempDir(), proxyParams, notMounted, writableAt(home))
			if err == nil {
				t.Errorf("%s (if_exists %v): rendered %v, want an error", name, ifExists, files)
			}
			for _, f := range files {
				if strings.Contains(readFile(t, f.Host), "PRIVATE KEY") {
					t.Errorf("%s: the secret was copied", name)
				}
			}
		}
	}

	// Outside every writable mount a symlink is followed, as for any ro
	// mount: dotfile managers link ~/.mavenrc and the like.
	m := contentMount("/etc/x", policy.ContentAppend, "tail\n", filepath.Join(home, ".env"))
	files, _, err := RenderContentMounts([]policy.Mount{m}, t.TempDir(), proxyParams, notMounted, noWritable)
	if err != nil || len(files) != 1 || readFile(t, files[0].Host) != "PRIVATE KEY\ntail\n" {
		t.Errorf("unwritable source: files=%v err=%v", files, err)
	}
}

// A source that is itself a writable mount (a file: true entry) is read from
// its parent directory.
func TestRenderContentMounts_SourceIsWritableMount(t *testing.T) {
	f := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := contentMount("/etc/x", policy.ContentAppend, "tail\n", f)
	files, _, err := RenderContentMounts([]policy.Mount{m}, t.TempDir(), proxyParams, notMounted, writableAt(f))
	if err != nil || len(files) != 1 || readFile(t, files[0].Host) != "{}\ntail\n" {
		t.Errorf("files=%v err=%v", files, err)
	}
}

func TestWritableRoot(t *testing.T) {
	home := t.TempDir()
	codex := filepath.Join(home, ".codex")
	if err := os.MkdirAll(filepath.Join(codex, "sessions"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "codex-link")
	if err := os.Symlink(codex, link); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: policy.Mounts(filepath.Join(codex, "sessions"), link),
		RO: policy.Mounts(home),
	}}
	opts := Options{RWAppend: []string{"/var/tmp"}}
	cases := []struct {
		path, root string
	}{
		// The outer mount wins over the one inside it.
		{filepath.Join(codex, "sessions", "a"), codex},
		// The symlinked mount covers its target and its own path.
		{filepath.Join(codex, ".env"), codex},
		{filepath.Join(link, ".env"), link},
		{"/var/tmp/x", "/var/tmp"},
		// ro mounts are not writable.
		{filepath.Join(home, ".bashrc"), ""},
		{"/var/tmpfoo", ""},
	}
	for _, c := range cases {
		root, ok := WritableRoot(cfg, opts, c.path)
		if root != c.root || ok != (c.root != "") {
			t.Errorf("WritableRoot(%s) = %q, %v, want %q", c.path, root, ok, c.root)
		}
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
