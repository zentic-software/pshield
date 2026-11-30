// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/pwd"
	"github.com/zentic-software/pshield/internal/workspace"
)

func TestNormalizeMountArg(t *testing.T) {
	// cwd /work/proj/sub inside workspace root /work/proj.
	cases := []struct {
		arg      string
		relative bool
		want     string
	}{
		{"/opt/a/", false, "/opt/a"},
		{"cache", false, "/work/proj/sub/cache"},
		{"../../shared", false, "/work/shared"},
		{"$HOME/.cache/x", false, "$HOME/.cache/x"},
		{"~/.config/x", false, "~/.config/x"},
		// {project_root} entries are kept verbatim (cleaning would collapse
		// "{project_root}/.." lexically).
		{"{project_root}/../x", false, "{project_root}/../x"},
		{"{project_root}/../x", true, "{project_root}/../x"},
		// --relative: plain paths become root-relative, inside or outside.
		{"cache", true, "{project_root}/sub/cache"},
		{"..", true, "{project_root}"},
		{"../../.git/modules/proj", true, "{project_root}/../.git/modules/proj"},
		{"/opt/a", true, "{project_root}/../../opt/a"},
		{"$HOME/x", true, "$HOME/x"},
	}
	for _, c := range cases {
		if got := normalizeMountArg("/work/proj/sub", "/work/proj", c.arg, c.relative); got != c.want {
			t.Errorf("normalizeMountArg(%q, relative=%v) = %q, want %q", c.arg, c.relative, got, c.want)
		}
	}
}

func TestWorkspaceMount_RelativeFlag(t *testing.T) {
	configDir := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte("workspaces:\n  - "+root+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, sub)
	d := Defaults{ConfigDir: configDir}

	// The flag may sit before or after the mode.
	if rc := runWorkspaceCommand([]string{"mount", "add", "--relative", "rw", "../../outside"}, d); rc != 0 {
		t.Fatalf("add --relative: rc=%d", rc)
	}
	if rc := runWorkspaceCommand([]string{"mount", "add", "ro", "--relative", "data"}, d); rc != 0 {
		t.Fatalf("add ro --relative: rc=%d", rc)
	}
	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := policy.Mounts("{project_root}/../outside"); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
	if want := policy.Mounts("{project_root}/sub/data"); !reflect.DeepEqual(cfg.Append.Filesystem.RO, want) {
		t.Errorf("append.filesystem.ro = %v, want %v", cfg.Append.Filesystem.RO, want)
	}

	// Removing by the plain (absolute) spelling finds the token entry.
	if rc := runWorkspaceCommand([]string{"mount", "remove", "rw", filepath.Join(filepath.Dir(root), "outside")}, d); rc != 0 {
		t.Fatalf("remove: rc=%d", rc)
	}
	cfg, err = workspace.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Append.Filesystem.RW) != 0 {
		t.Errorf("rw entry not removed: %v", cfg.Append.Filesystem.RW)
	}
}

// chdir switches the process cwd for the duration of the test. Tests in this
// package do not run in parallel, so mutating the cwd is safe.
func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func TestWorkspaceMount_AddListRemove(t *testing.T) {
	configDir := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte("workspaces:\n  - "+root+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, sub) // walk-up must find the enclosing workspace root

	d := Defaults{ConfigDir: configDir}
	if rc := runWorkspaceCommand([]string{"mount", "add", "rw", "/opt/extra", "build"}, d); rc != 0 {
		t.Fatalf("add rw: rc=%d", rc)
	}
	if rc := runWorkspaceCommand([]string{"mount", "add", "ro", "$HOME/.config/tool"}, d); rc != 0 {
		t.Fatalf("add ro: rc=%d", rc)
	}
	if rc := runWorkspaceCommand([]string{"mount", "list"}, d); rc != 0 {
		t.Fatalf("list: rc=%d", rc)
	}

	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := policy.Mounts("/opt/extra", filepath.Join(sub, "build")); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
	if want := policy.Mounts("$HOME/.config/tool"); !reflect.DeepEqual(cfg.Append.Filesystem.RO, want) {
		t.Errorf("append.filesystem.ro = %v, want %v", cfg.Append.Filesystem.RO, want)
	}

	if rc := runWorkspaceCommand([]string{"mount", "remove", "rw", "/opt/extra"}, d); rc != 0 {
		t.Fatalf("remove: rc=%d", rc)
	}
	cfg, err = workspace.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := policy.Mounts(filepath.Join(sub, "build")); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("after remove, append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
}

// captureStdout returns what f prints to os.Stdout.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		data, _ := io.ReadAll(r)
		done <- data
	}()
	f()
	os.Stdout = old
	_ = w.Close()
	return string(<-done)
}

func TestWorkspaceMount_IncludedFiles(t *testing.T) {
	configDir := t.TempDir()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte("workspaces:\n  - "+root+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, workspace.ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	rootFile := filepath.Join(root, workspace.ConfigPath)
	frag := filepath.Join(root, workspace.ConfigDir, "mounts.yaml")
	for p, content := range map[string]string{rootFile: "include: [mounts.yaml]\n", frag: ""} {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	chdir(t, root)
	d := Defaults{ConfigDir: configDir}

	out := captureStdout(t, func() {
		if rc := runWorkspaceCommand([]string{"mount", "add", "--file", "mounts.yaml", "ro", "/opt/a"}, d); rc != 0 {
			t.Errorf("add --file: rc=%d", rc)
		}
	})
	if !strings.Contains(out, "added \"/opt/a\" to append.filesystem.ro in "+frag) {
		t.Errorf("add output = %q", out)
	}
	if rc := runWorkspaceCommand([]string{"mount", "add", "--file=other.yaml", "ro", "/opt/b"}, d); rc == 0 {
		t.Error("add --file naming a file outside include: should fail")
	}

	out = captureStdout(t, func() { runWorkspaceCommand([]string{"mount", "list"}, d) })
	if !strings.Contains(out, "config:    "+rootFile+"\nconfig:    "+frag+"\nappend.filesystem.ro:\n  - /opt/a\n") {
		t.Errorf("list output = %q, want the entry under its file", out)
	}

	out = captureStdout(t, func() { runWorkspaceCommand([]string{"mount", "remove", "--file", "config.yaml", "ro", "/opt/a"}, d) })
	if !strings.Contains(out, "is not in config.yaml; it is in append.filesystem.ro of "+frag) {
		t.Errorf("remove --file output = %q", out)
	}
	out = captureStdout(t, func() { runWorkspaceCommand([]string{"mount", "remove", "ro", "/opt/a"}, d) })
	if !strings.Contains(out, "removed \"/opt/a\" from append.filesystem.ro in "+frag) {
		t.Errorf("remove output = %q", out)
	}
}

func TestShowExistingConfig_PrintsIncludedFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, workspace.ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	frag := filepath.Join(root, workspace.ConfigDir, "net.yaml")
	for p, content := range map[string]string{
		filepath.Join(root, workspace.ConfigPath): "include: [net.yaml]\n",
		frag: "append:\n  share: [net]\n",
	} {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := captureStdout(t, func() { showExistingConfig(root) })
	for _, want := range []string{"  | include: [net.yaml]\n", frag + " already has settings", "  |   share: [net]\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("registration output lacks %q:\n%s", want, out)
		}
	}
}

func TestWorkspaceMount_RequiresRegisteredWorkspace(t *testing.T) {
	configDir := t.TempDir()
	dir := t.TempDir()
	chdir(t, dir)

	if rc := runWorkspaceCommand([]string{"mount", "add", "rw", "/opt/extra"}, Defaults{ConfigDir: configDir}); rc == 0 {
		t.Fatal("expected failure outside a registered workspace")
	}
	if _, err := os.Stat(filepath.Join(dir, workspace.ConfigPath)); !os.IsNotExist(err) {
		t.Error("no config should be written outside a registered workspace")
	}
}

func TestWorkspaceMount_BadArgs(t *testing.T) {
	d := Defaults{ConfigDir: t.TempDir()}
	for _, args := range [][]string{
		{"mount"},
		{"mount", "add", "rw"},
		{"mount", "add", "dev", "/x"},
		{"mount", "frob", "rw", "/x"},
		{"mount", "list", "extra"},
	} {
		if rc := runWorkspaceCommand(args, d); rc == 0 {
			t.Errorf("args %v: expected non-zero rc", args)
		}
	}
}

func TestWorkspaceAdd_NestedAndRealPath(t *testing.T) {
	configDir := t.TempDir()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outer := filepath.Join(base, "outer")
	inner := filepath.Join(outer, "inner")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte("pwd:\n  allow:\n    - "+link+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := Defaults{ConfigDir: configDir}

	// Inner first, then its ancestor: both directions of nesting are allowed.
	// The inner one is typed through a symlink that only pwd.allow knows.
	if rc := runWorkspaceCommand([]string{"add", filepath.Join(link, "outer", "inner")}, d); rc != 0 {
		t.Fatalf("add inner: rc=%d", rc)
	}
	if rc := runWorkspaceCommand([]string{"add", filepath.Join(link, "outer")}, d); rc != 0 {
		t.Fatalf("add outer (ancestor of a registered workspace): rc=%d", rc)
	}
	if rc := runWorkspaceCommand([]string{"add", inner}, d); rc == 0 {
		t.Error("re-adding inner by its real path should be rejected as a duplicate")
	}
	roots, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{inner, outer}; !reflect.DeepEqual(roots, want) {
		t.Errorf("registered roots = %v, want real paths %v", roots, want)
	}

	// remove accepts the symlinked spelling of a real-path registration.
	if rc := runWorkspaceCommand([]string{"remove", filepath.Join(link, "outer", "inner")}, d); rc != 0 {
		t.Fatalf("remove inner: rc=%d", rc)
	}
	if roots, _ = pwd.LoadWorkspaceRoots(configDir); !reflect.DeepEqual(roots, []string{outer}) {
		t.Errorf("after remove: roots = %v, want [%s]", roots, outer)
	}
}

func TestHasSettings(t *testing.T) {
	for doc, want := range map[string]bool{
		"":                          false,
		"# only a comment\n\n  # x": false,
		"append:\n  share: [pid]\n": true,
	} {
		if got := hasSettings(doc); got != want {
			t.Errorf("hasSettings(%q) = %v, want %v", doc, got, want)
		}
	}
}

func TestSanitizeLine(t *testing.T) {
	in := "a\x1b[2Jb\tc\u202ed\xffe"
	if got, want := sanitizeLine(in), "a?[2Jb\tc?d?e"; got != want {
		t.Errorf("sanitizeLine(%q) = %q, want %q", in, got, want)
	}
}

// list marks a registered root that no longer exists, and prune unregisters
// exactly those.
func TestWorkspacePrune_RemovesOnlyMissingRoots(t *testing.T) {
	configDir := t.TempDir()
	kept := t.TempDir()
	gone := filepath.Join(t.TempDir(), "moved-away")
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte("workspaces:\n  - "+kept+"\n  - "+gone+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := Defaults{ConfigDir: configDir}

	out := captureStdout(t, func() { runWorkspaceCommand([]string{"list"}, d) })
	if !strings.Contains(out, kept+"\n") || !strings.Contains(out, gone+"  (missing") {
		t.Errorf("list output = %q, want %s plain and %s marked missing", out, kept, gone)
	}

	out = captureStdout(t, func() {
		if rc := runWorkspaceCommand([]string{"prune"}, d); rc != 0 {
			t.Errorf("prune: rc=%d", rc)
		}
	})
	if !strings.Contains(out, gone) || strings.Contains(out, kept) {
		t.Errorf("prune output = %q, want only %s", out, gone)
	}
	roots, err := pwd.LoadWorkspaceRoots(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(roots, []string{kept}) {
		t.Errorf("after prune, workspaces = %v, want [%s]", roots, kept)
	}
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Errorf("prune created %s (stat err %v)", gone, err)
	}

	out = captureStdout(t, func() { runWorkspaceCommand([]string{"prune"}, d) })
	if !strings.Contains(out, "No missing workspaces.") {
		t.Errorf("second prune output = %q", out)
	}
	if rc := runWorkspaceCommand([]string{"prune", kept}, d); rc == 0 {
		t.Error("prune with a path argument should fail")
	}
}
