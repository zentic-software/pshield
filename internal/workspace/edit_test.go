// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func identity(s string) string { return s }

// donePaths keeps the paths an edit added or removed, which is what the
// single-file tests check.
func donePaths(edits []MountEdit, err error) ([]string, error) {
	var out []string
	for _, e := range edits {
		if e.Done {
			out = append(out, e.Path)
		}
	}
	return out, err
}

func readWSConfig(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, ConfigPath))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestAppendMounts_CreatesMissingFile(t *testing.T) {
	root := t.TempDir()
	added, err := donePaths(AppendMounts(root, "", "rw", []string{"/opt/a", "/opt/b"}, identity))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if !reflect.DeepEqual(added, []string{"/opt/a", "/opt/b"}) {
		t.Errorf("added = %v", added)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := policy.Mounts("/opt/a", "/opt/b"); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
}

func TestAppendMounts_EmptyFile(t *testing.T) {
	root := t.TempDir()
	if err := EnsureDir(root); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendMounts(root, "", "ro", []string{"/opt/ro"}, identity); err != nil {
		t.Fatalf("append: %v", err)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := policy.Mounts("/opt/ro"); !reflect.DeepEqual(cfg.Append.Filesystem.RO, want) {
		t.Errorf("append.filesystem.ro = %v, want %v", cfg.Append.Filesystem.RO, want)
	}
}

func TestAppendMounts_PreservesCommentsAndOtherFields(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `# project overrides
append:
  network:
    allow:
      - "tcp://staging.example.com:443" # staging API
  filesystem:
    rw:
      - /opt/existing
overwrite:
  forward_host_to_sandbox: [5432]
`)
	if _, err := AppendMounts(root, "", "rw", []string{"/opt/new"}, identity); err != nil {
		t.Fatalf("append: %v", err)
	}
	out := readWSConfig(t, root)
	for _, s := range []string{"# project overrides", "# staging API"} {
		if !strings.Contains(out, s) {
			t.Errorf("comment %q lost:\n%s", s, out)
		}
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := policy.Mounts("/opt/existing", "/opt/new"); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
	if !reflect.DeepEqual(cfg.Append.Network.Allow, []string{"tcp://staging.example.com:443"}) {
		t.Errorf("append.network.allow = %v", cfg.Append.Network.Allow)
	}
	if !reflect.DeepEqual(cfg.Overwrite.ForwardHostToSandbox, []int{5432}) {
		t.Errorf("overwrite.forward_host_to_sandbox = %v", cfg.Overwrite.ForwardHostToSandbox)
	}
}

func TestAppendMounts_Idempotent(t *testing.T) {
	root := t.TempDir()
	if _, err := AppendMounts(root, "", "rw", []string{"/opt/a"}, identity); err != nil {
		t.Fatal(err)
	}
	before := readWSConfig(t, root)
	added, err := donePaths(AppendMounts(root, "", "rw", []string{"/opt/a"}, identity))
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Errorf("added = %v, want none", added)
	}
	if after := readWSConfig(t, root); after != before {
		t.Errorf("file changed on no-op append:\n%s", after)
	}
}

func TestAppendMounts_NullAppendSection(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "append:\n")
	if _, err := AppendMounts(root, "", "rw", []string{"/opt/a"}, identity); err != nil {
		t.Fatalf("append: %v", err)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Append.Filesystem.RW) != 1 {
		t.Errorf("append.filesystem.rw = %v", cfg.Append.Filesystem.RW)
	}
}

func TestAppendMounts_RejectsOverwriteConflict(t *testing.T) {
	root := t.TempDir()
	original := "overwrite:\n  filesystem:\n    rw:\n      - /opt/only\n"
	writeWSConfig(t, root, original)
	_, err := AppendMounts(root, "", "rw", []string{"/opt/a"}, identity)
	if err == nil || !strings.Contains(err.Error(), "both append and overwrite") {
		t.Fatalf("expected conflict error, got %v", err)
	}
	if got := readWSConfig(t, root); got != original {
		t.Errorf("file modified despite validation failure:\n%s", got)
	}
}

func TestAppendMounts_RejectsPshieldDir(t *testing.T) {
	root := t.TempDir()
	_, err := AppendMounts(root, "", "rw", []string{filepath.Join(root, ConfigDir)}, identity)
	if err == nil || !strings.Contains(err.Error(), ConfigDir) {
		t.Fatalf("expected .pshield guard error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, ConfigPath)); !os.IsNotExist(statErr) {
		t.Errorf("config file should not have been created")
	}
}

func TestAppendMounts_RejectsInvalidExistingConfig(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "bogus: 1\n")
	if _, err := AppendMounts(root, "", "rw", []string{"/opt/a"}, identity); err == nil {
		t.Fatal("expected error for invalid existing config")
	}
}

func TestAppendMounts_RejectsBadMode(t *testing.T) {
	if _, err := AppendMounts(t.TempDir(), "", "dev_bind", []string{"/dev/dri"}, identity); err == nil {
		t.Fatal("expected error for unsupported mode")
	}
}

func TestAppendMounts_PreservesFileMode(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "")
	p := filepath.Join(root, ConfigPath)
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendMounts(root, "", "ro", []string{"/opt/a"}, identity); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestRemoveMounts_RemovesAndPrunes(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `append:
  network:
    allow: ["tcp://staging.example.com:443"]
  filesystem:
    rw:
      - /opt/a
      - host: /opt/creds
        sandbox: /home/u/.creds
`)
	removed, err := donePaths(RemoveMounts(root, "", "rw", []string{"/opt/a", "/opt/creds", "/opt/absent"}, identity))
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if !reflect.DeepEqual(removed, []string{"/opt/a", "/opt/creds"}) {
		t.Errorf("removed = %v", removed)
	}
	out := readWSConfig(t, root)
	if strings.Contains(out, "filesystem") {
		t.Errorf("empty filesystem section should be pruned:\n%s", out)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !reflect.DeepEqual(cfg.Append.Network.Allow, []string{"tcp://staging.example.com:443"}) {
		t.Errorf("append.network.allow = %v", cfg.Append.Network.Allow)
	}
}

func TestRemoveMounts_PrunesEmptyAppend(t *testing.T) {
	root := t.TempDir()
	if _, err := AppendMounts(root, "", "ro", []string{"/opt/a"}, identity); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveMounts(root, "", "ro", []string{"/opt/a"}, identity); err != nil {
		t.Fatal(err)
	}
	if out := strings.TrimSpace(readWSConfig(t, root)); out != "{}" {
		t.Errorf("expected empty mapping, got:\n%s", out)
	}
}

func TestRemoveMounts_MissingFileNoop(t *testing.T) {
	root := t.TempDir()
	removed, err := donePaths(RemoveMounts(root, "", "rw", []string{"/opt/a"}, identity))
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(removed) != 0 {
		t.Errorf("removed = %v", removed)
	}
	if _, statErr := os.Stat(filepath.Join(root, ConfigPath)); !os.IsNotExist(statErr) {
		t.Errorf("no-op remove should not create the config file")
	}
}

// yaml.v3 parses a comments-only file as an empty document and drops the
// comments; the editor must keep them (and keep them on later edits).
func TestAppendMounts_CommentOnlyFileKeepsComments(t *testing.T) {
	root := t.TempDir()
	const comments = "# Per-project overrides.\n#\n# append:\n#   network:\n#     allow: [example.com]\n"
	if err := os.MkdirAll(filepath.Join(root, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ConfigPath), []byte(comments), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/opt/a", "/opt/b"} {
		if _, err := AppendMounts(root, "", "rw", []string{p}, identity); err != nil {
			t.Fatalf("append %s: %v", p, err)
		}
		if out := readWSConfig(t, root); !strings.HasPrefix(out, comments) {
			t.Fatalf("after adding %s, comments lost:\n%s", p, out)
		}
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := policy.Mounts("/opt/a", "/opt/b"); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
}

// A content entry's host: names the file its text is combined with, not a
// mount, so `mount remove` must leave it alone.
func TestRemoveMounts_KeepsContentEntries(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `append:
  filesystem:
    ro:
      - /etc/ssh/ssh_config
      - host: /etc/ssh/ssh_config
        sandbox: /etc/ssh/ssh_config
        mode: prepend
        content: "Host *\n"
`)
	removed, err := donePaths(RemoveMounts(root, "", "ro", []string{"/etc/ssh/ssh_config"}, identity))
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(removed) != 1 {
		t.Errorf("removed = %v, want only the plain mount", removed)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if ro := cfg.Append.Filesystem.RO; len(ro) != 1 || !ro[0].IsContent {
		t.Errorf("append.filesystem.ro = %+v, want the content entry kept", ro)
	}
}
