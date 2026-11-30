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

// writeWSFile writes <root>/.pshield/<name>.
func writeWSFile(t *testing.T, root, name, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, ConfigDir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadErr(t *testing.T, root, want string) {
	t.Helper()
	_, err := LoadConfig(root)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("LoadConfig error = %v, want one containing %q", err, want)
	}
}

func TestInclude_MergesAsOneFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, `include: [net.yaml, commands.yaml]
append:
  network:
    allow: ["tcp://a.example:443"]
  filesystem:
    rw: [/opt/a]
commands:
  - match: "make a"
    append:
      forward_sandbox_to_host: [4000]
`)
	writeWSFile(t, root, "net.yaml", `append:
  network:
    allow: ["tcp://b.example:443", "tcp://a.example:443"]
overwrite:
  share: []
`)
	writeWSFile(t, root, "commands.yaml", `commands:
  - match: "make **"
    append:
      forward_sandbox_to_host: [5000]
`)
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"tcp://a.example:443", "tcp://b.example:443"}; !reflect.DeepEqual(cfg.Append.Network.Allow, want) {
		t.Errorf("append.network.allow = %v, want %v", cfg.Append.Network.Allow, want)
	}
	if want := policy.Mounts("/opt/a"); !reflect.DeepEqual(cfg.Append.Filesystem.RW, want) {
		t.Errorf("append.filesystem.rw = %v, want %v", cfg.Append.Filesystem.RW, want)
	}
	// An explicit empty list in a fragment keeps its meaning (clear the list).
	if cfg.Overwrite.Share == nil || len(cfg.Overwrite.Share) != 0 {
		t.Errorf("overwrite.share = %#v, want an empty non-nil list", cfg.Overwrite.Share)
	}
	// The root file's rules come first, so "make a" hits its own rule.
	rule, pattern := cfg.MatchRule("make", []string{"a"})
	if pattern != "make a" || !reflect.DeepEqual(rule.Append.ForwardSandboxToHost, []int{4000}) {
		t.Errorf("MatchRule(make a) = %q %v, want the root file's rule", pattern, rule)
	}
	if _, pattern := cfg.MatchRule("make", []string{"b"}); pattern != "make **" {
		t.Errorf("MatchRule(make b) = %q, want the included rule", pattern)
	}
	var names []string
	for _, f := range cfg.Files() {
		names = append(names, filepath.Base(f.Path()))
	}
	if want := []string{"config.yaml", "net.yaml", "commands.yaml"}; !reflect.DeepEqual(names, want) {
		t.Errorf("Files() = %v, want %v", names, want)
	}
}

func TestInclude_ApplyMatchesSingleFile(t *testing.T) {
	split, single := t.TempDir(), t.TempDir()
	writeWSConfig(t, split, "include: [more.yaml]\nappend:\n  share: [ipc]\n")
	writeWSFile(t, split, "more.yaml", "overwrite:\n  network:\n    allow: []\n")
	writeWSConfig(t, single, "append:\n  share: [ipc]\noverwrite:\n  network:\n    allow: []\n")

	var got [2]policy.Config
	for i, root := range []string{split, single} {
		cfg, err := LoadConfig(root)
		if err != nil {
			t.Fatal(err)
		}
		got[i].Network.Allow = []string{"tcp://profile.example:443"}
		cfg.Apply(&got[i])
	}
	if !reflect.DeepEqual(got[0], got[1]) {
		t.Errorf("split config applies as %+v, single file as %+v", got[0], got[1])
	}
	if got[0].Network.Allow == nil || len(got[0].Network.Allow) != 0 {
		t.Errorf("network.allow = %#v, want deny-all from the fragment's overwrite", got[0].Network.Allow)
	}
}

func TestInclude_RejectsBadNames(t *testing.T) {
	for name, want := range map[string]string{
		`"sub/x.yaml"`:   "without a directory",
		`"../x.yaml"`:    "without a directory",
		`"x.json"`:       "must end in .yaml or .yml",
		`config.yml`:     "root config file name",
		`config.yaml`:    "root config file name",
		`""`:             "without a directory",
		`a.yaml, a.yaml`: "listed twice",
	} {
		root := t.TempDir()
		writeWSConfig(t, root, "include: ["+name+"]\n")
		writeWSFile(t, root, "a.yaml", "")
		loadErr(t, root, want)
	}
}

func TestInclude_MissingFileFailsClosed(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [narrow.yaml]\n")
	loadErr(t, root, "does not exist")
}

func TestInclude_OnlyInRootFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	writeWSFile(t, root, "a.yaml", "include: [b.yaml]\n")
	writeWSFile(t, root, "b.yaml", "")
	loadErr(t, root, "include: is only allowed in config.yaml")
}

func TestInclude_StrictSchemaNamesFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	writeWSFile(t, root, "a.yaml", "append:\n  bogus: 1\n")
	loadErr(t, root, "a.yaml")
}

func TestInclude_RejectsSymlinkedFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	target := filepath.Join(root, "writable.yaml")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, ConfigDir, "a.yaml")); err != nil {
		t.Fatal(err)
	}
	loadErr(t, root, "is a symlink")
}

func TestInclude_RejectsHardLinkedFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	p := writeWSFile(t, root, "a.yaml", "")
	if err := os.Link(p, filepath.Join(root, "writable.yaml")); err != nil {
		t.Fatal(err)
	}
	loadErr(t, root, "hard links")
}

func TestInclude_CrossFileConflicts(t *testing.T) {
	for _, tc := range []struct{ root, frag, want string }{
		{"overwrite:\n  share: [ipc]\n", "overwrite:\n  share: []\n", "overwrite.share is also set in"},
		{"append:\n  share: [ipc]\n", "overwrite:\n  share: []\n", "overwrite.share conflicts with append.share"},
		{"overwrite:\n  filesystem:\n    rw: []\n", "append:\n  filesystem:\n    rw: [/x]\n", "append.filesystem.rw conflicts with overwrite.filesystem.rw"},
		{"overwrite:\n  network:\n    keep_proxy_env_on_share_net: true\n", "overwrite:\n  network:\n    keep_proxy_env_on_share_net: false\n", "keep_proxy_env_on_share_net is also set"},
		{"append:\n  environment:\n    overwrite: {K: a}\n", "append:\n  environment:\n    overwrite: {K: b}\n", "append.environment.overwrite.K is also set"},
	} {
		root := t.TempDir()
		writeWSConfig(t, root, "include: [a.yaml]\n"+tc.root)
		writeWSFile(t, root, "a.yaml", tc.frag)
		loadErr(t, root, tc.want)
	}
}

func TestInclude_AppendsAcrossFilesAreFine(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\nappend:\n  environment:\n    overwrite: {A: \"1\"}\n    env_file: one.env\n")
	writeWSFile(t, root, "a.yaml", "append:\n  environment:\n    overwrite: {B: \"2\"}\n    env_file: two.env\n")
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"A": "1", "B": "2"}; !reflect.DeepEqual(cfg.Append.Environment.Overwrite, want) {
		t.Errorf("append.environment.overwrite = %v, want %v", cfg.Append.Environment.Overwrite, want)
	}
	if want := (StringList{"one.env", "two.env"}); !reflect.DeepEqual(cfg.Append.Environment.EnvFile, want) {
		t.Errorf("append.environment.env_file = %v, want %v (file order)", cfg.Append.Environment.EnvFile, want)
	}
}

func TestInclude_CheckFilesystemMountsNamesFile(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	writeWSFile(t, root, "a.yaml", "append:\n  filesystem:\n    rw: [\"{project_root}/.pshield\"]\n")
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResolveProjectRoot(root)
	err = cfg.CheckFilesystemMounts(root, identity)
	if err == nil || !strings.Contains(err.Error(), filepath.Join(ConfigDir, "a.yaml")) {
		t.Errorf("CheckFilesystemMounts = %v, want an error naming a.yaml", err)
	}
}

func TestRootConfig_YmlAndBoth(t *testing.T) {
	root := t.TempDir()
	writeWSFile(t, root, "config.yml", "append:\n  share: [ipc]\n")
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Append.Share, []string{"ipc"}) {
		t.Errorf("config.yml not loaded: share = %v", cfg.Append.Share)
	}
	// EnsureDir must not add a config.yaml next to it (that would be "both").
	if err := EnsureDir(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ConfigPath)); !os.IsNotExist(err) {
		t.Errorf("EnsureDir created config.yaml next to config.yml")
	}
	writeWSConfig(t, root, "")
	loadErr(t, root, "keep one")
}

// ---- editors across files ----

func TestAppendMounts_File(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [mounts.yaml]\n")
	frag := writeWSFile(t, root, "mounts.yaml", "append:\n  filesystem:\n    ro: [/opt/old]\n")

	edits, err := AppendMounts(root, "mounts.yaml", "ro", []string{"/opt/new", "/opt/old"}, identity)
	if err != nil {
		t.Fatal(err)
	}
	want := []MountEdit{{Path: "/opt/new", File: frag, Done: true}, {Path: "/opt/old", File: frag}}
	if !reflect.DeepEqual(edits, want) {
		t.Errorf("edits = %+v, want %+v", edits, want)
	}
	if got := readWSConfig(t, root); got != "include: [mounts.yaml]\n" {
		t.Errorf("root file changed: %q", got)
	}
	// Without --file the root file is the target, but an entry already in a
	// fragment is reported where it is, not added twice.
	edits, err = AppendMounts(root, "", "ro", []string{"/opt/new"}, identity)
	if err != nil {
		t.Fatal(err)
	}
	if want := []MountEdit{{Path: "/opt/new", File: frag}}; !reflect.DeepEqual(edits, want) {
		t.Errorf("edits = %+v, want %+v", edits, want)
	}
}

func TestAppendMounts_FileMustBeIncluded(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "")
	writeWSFile(t, root, "stray.yaml", "")
	for _, file := range []string{"stray.yaml", "../config.yaml", "config.yml"} {
		if _, err := AppendMounts(root, file, "rw", []string{"/opt/a"}, identity); err == nil ||
			!strings.Contains(err.Error(), "add it there first") {
			t.Errorf("AppendMounts(--file %s) = %v, want a not-included error", file, err)
		}
	}
	if _, err := AppendMounts(root, "config.yaml", "rw", []string{"/opt/a"}, identity); err != nil {
		t.Errorf("--file naming the root file: %v", err)
	}
}

func TestAppendMounts_ValidatesAcrossFilesBeforeWriting(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	writeWSFile(t, root, "a.yaml", "overwrite:\n  filesystem:\n    rw: [/opt/only]\n")
	_, err := AppendMounts(root, "", "rw", []string{"/opt/a"}, identity)
	if err == nil || !strings.Contains(err.Error(), "a.yaml: overwrite.filesystem.rw conflicts with append.filesystem.rw") {
		t.Errorf("AppendMounts = %v, want a cross-file conflict", err)
	}
	if got := readWSConfig(t, root); got != "include: [a.yaml]\n" {
		t.Errorf("root file written despite the conflict: %q", got)
	}
}

func TestAppendMounts_RefusesHardLinkedTarget(t *testing.T) {
	root := t.TempDir()
	writeWSConfig(t, root, "include: [a.yaml]\n")
	p := writeWSFile(t, root, "a.yaml", "")
	if err := os.Link(p, filepath.Join(root, "writable.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendMounts(root, "a.yaml", "rw", []string{"/opt/a"}, identity); err == nil {
		t.Error("AppendMounts wrote through a hard-linked fragment")
	}
}

func TestRemoveMounts_AcrossFiles(t *testing.T) {
	root := t.TempDir()
	rootFile := filepath.Join(root, ConfigPath)
	writeWSConfig(t, root, "include: [a.yaml]\nappend:\n  filesystem:\n    rw: [/opt/x]\n")
	frag := writeWSFile(t, root, "a.yaml", "append:\n  filesystem:\n    rw: [/opt/y, /opt/x]\n")

	// --file the root: /opt/y is only in the fragment, so it is reported there.
	edits, err := RemoveMounts(root, "config.yaml", "rw", []string{"/opt/y"}, identity)
	if err != nil {
		t.Fatal(err)
	}
	if want := []MountEdit{{Path: "/opt/y", File: frag}}; !reflect.DeepEqual(edits, want) {
		t.Errorf("edits = %+v, want %+v", edits, want)
	}

	// Without --file every file holding the entry is edited.
	edits, err = RemoveMounts(root, "", "rw", []string{"/opt/x", "/opt/y"}, identity)
	if err != nil {
		t.Fatal(err)
	}
	want := []MountEdit{
		{Path: "/opt/x", File: rootFile, Done: true},
		{Path: "/opt/y", File: frag, Done: true},
		{Path: "/opt/x", File: frag, Done: true},
	}
	if !reflect.DeepEqual(edits, want) {
		t.Errorf("edits = %+v, want %+v", edits, want)
	}
	cfg, err := LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Append.Filesystem.RW) != 0 {
		t.Errorf("append.filesystem.rw = %v after removing everything", cfg.Append.Filesystem.RW)
	}
}
