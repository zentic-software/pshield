// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeProfile drops a minimal valid tool profile YAML into dir.
func writeProfile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const aliasProfile = "network:\n  allow:\n    - \"tcp://example.com:443\"\n"

func exeVarProfile(varName string) string {
	return "install:\n  method: exe_var\n  var: " + varName + "\n" + aliasProfile
}

func testDefaults(t *testing.T) Defaults {
	t.Helper()
	base := t.TempDir()
	return Defaults{
		ConfigDir: filepath.Join(base, "etc"),
		ShareDir:  filepath.Join(base, "share"),
		BinDir:    filepath.Join(base, "bin"),
		ShimDir:   filepath.Join(base, "shim"), // explicit so tests never touch real HOME
	}
}

func TestStripAliasBlock(t *testing.T) {
	in := "line1\n" + aliasesBeginMarker + "\nalias npm=\"x\"\n" + aliasesEndMarker + "\nline2\n"
	got := stripAliasBlock(in)
	if strings.Contains(got, aliasesBeginMarker) || strings.Contains(got, "alias npm") {
		t.Fatalf("block not stripped: %q", got)
	}
	if !strings.Contains(got, "line1") || !strings.Contains(got, "line2") {
		t.Fatalf("surrounding content lost: %q", got)
	}
}

func TestDiscoverProfiles_UnionAndConfigExcluded(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "npm", aliasProfile)
	writeProfile(t, d.ShareDir, "pip", aliasProfile)
	writeProfile(t, d.ConfigDir, "npm", aliasProfile) // override — deduped
	writeProfile(t, d.ConfigDir, "vault", aliasProfile)
	writeProfile(t, d.ShareDir, "config", aliasProfile) // must be excluded

	got := discoverProfiles(d)
	want := []string{"npm", "pip", "vault"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("discoverProfiles = %v, want %v", got, want)
	}
}

func TestDiscoverProfiles_YmlExtension(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "npm", aliasProfile)
	if err := os.MkdirAll(d.ConfigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d.ConfigDir, "mvn.yml"), []byte(aliasProfile), 0o644); err != nil {
		t.Fatal(err)
	}

	got := discoverProfiles(d)
	want := []string{"mvn", "npm"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("discoverProfiles = %v, want %v", got, want)
	}
}

func TestAliasesInstallIsIdempotent(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "npm", aliasProfile)
	writeProfile(t, d.ShareDir, "pip", aliasProfile)
	rc := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(rc, []byte("# existing user content\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("first install returned %d", code)
	}
	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("second install returned %d", code)
	}

	data, _ := os.ReadFile(rc)
	content := string(data)
	if n := strings.Count(content, aliasesBeginMarker); n != 1 {
		t.Fatalf("expected exactly one managed block, got %d:\n%s", n, content)
	}
	if !strings.Contains(content, "# existing user content") {
		t.Fatalf("user content lost:\n%s", content)
	}
	if !strings.Contains(content, `alias npm="pshield run npm"`) ||
		!strings.Contains(content, `alias pip="pshield run pip"`) {
		t.Fatalf("expected alias lines, got:\n%s", content)
	}
}

func TestAliasesInstallEmitsFunctionBlock(t *testing.T) {
	d := testDefaults(t)
	// A function-method profile whose body must land verbatim in the managed
	// block (and be re-strippable as one unit on reinstall).
	writeProfile(t, d.ShareDir, "nvm", "install:\n  method: function\n  function: |\n    nvm() {\n      pshield run nvm \"$@\"\n    }\n")
	rc := filepath.Join(t.TempDir(), ".bashrc")

	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("install returned %d", code)
	}
	data, _ := os.ReadFile(rc)
	content := string(data)
	if !strings.Contains(content, "nvm() {") || !strings.Contains(content, `pshield run nvm "$@"`) {
		t.Fatalf("function body not emitted:\n%s", content)
	}
	// No alias/export forms should be generated for a function-method tool.
	if strings.Contains(content, `alias nvm=`) || strings.Contains(content, "export ") {
		t.Fatalf("unexpected alias/export for function method:\n%s", content)
	}
	// Reinstall must not duplicate the block.
	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("second install returned %d", code)
	}
	data, _ = os.ReadFile(rc)
	if n := strings.Count(string(data), "nvm() {"); n != 1 {
		t.Fatalf("expected exactly one function block after reinstall, got %d:\n%s", n, string(data))
	}
}

func TestAliasesInstallCreatesExeVarShimSymlink(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "conda", exeVarProfile("CONDA_EXE"))
	rc := filepath.Join(t.TempDir(), ".bashrc")

	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("install returned %d", code)
	}

	shim := filepath.Join(d.ShimDir, "pshield-conda")
	fi, err := os.Lstat(shim)
	if err != nil {
		t.Fatalf("exe_var shim not created: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("shim should be a symlink, got mode %v", fi.Mode())
	}
	target, _ := os.Readlink(shim)
	if want := filepath.Join(d.BinDir, "pshield"); target != want {
		t.Fatalf("shim target = %q, want %q", target, want)
	}
	data, _ := os.ReadFile(rc)
	if !strings.Contains(string(data), "export CONDA_EXE="+shim) {
		t.Fatalf("expected export line pointing at the shim, got:\n%s", string(data))
	}
}

func TestAliasesUninstallRemovesBlockAndShim(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "npm", aliasProfile)
	writeProfile(t, d.ShareDir, "conda", exeVarProfile("CONDA_EXE"))
	rc := filepath.Join(t.TempDir(), ".bashrc")
	if err := os.WriteFile(rc, []byte("# keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	runAliasesInstall(rc, d, nil)
	shim := filepath.Join(d.ShimDir, "pshield-conda")
	if _, err := os.Lstat(shim); err != nil {
		t.Fatalf("precondition: shim should exist: %v", err)
	}

	if code := runAliasesUninstall(rc, d, nil); code != 0 {
		t.Fatalf("uninstall returned %d", code)
	}

	data, _ := os.ReadFile(rc)
	if strings.Contains(string(data), aliasesBeginMarker) {
		t.Fatalf("managed block not removed:\n%s", string(data))
	}
	if !strings.Contains(string(data), "# keep me") {
		t.Fatalf("user content lost:\n%s", string(data))
	}
	if _, err := os.Lstat(shim); !os.IsNotExist(err) {
		t.Fatalf("exe_var shim not removed (err=%v)", err)
	}
}

// A pre-existing shim symlink in a read-only ShimDir (e.g. created earlier by a
// root `make install`) must be left untouched, and a non-root `aliases install`
// must still succeed and emit the export — no root, no rewrite.
func TestAliasesInstallReusesExistingShimWithoutWrite(t *testing.T) {
	d := testDefaults(t)
	writeProfile(t, d.ShareDir, "conda", exeVarProfile("CONDA_EXE"))
	if err := os.MkdirAll(d.ShimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(d.ShimDir, "pshield-conda")
	target := filepath.Join(d.BinDir, "pshield")
	if err := os.Symlink(target, shim); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d.ShimDir, 0o555); err != nil { // read-only shim dir
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(d.ShimDir, 0o755) })

	rc := filepath.Join(t.TempDir(), ".bashrc")
	if code := runAliasesInstall(rc, d, nil); code != 0 {
		t.Fatalf("install returned %d (should reuse the pre-existing shim)", code)
	}
	data, _ := os.ReadFile(rc)
	if !strings.Contains(string(data), "export CONDA_EXE="+shim) {
		t.Fatalf("expected export line, got:\n%s", string(data))
	}
	if got, _ := os.Readlink(shim); got != target {
		t.Fatalf("pre-existing shim target changed: %q", got)
	}
}

func TestMultiCallArgs(t *testing.T) {
	tests := []struct {
		argv0 string
		args  []string
		want  []string
	}{
		{"/usr/local/bin/pshield", []string{"run", "npm"}, []string{"run", "npm"}},
		{"/home/u/.local/share/pshield/bin/pshield-conda", []string{"shell.posix", "activate"},
			[]string{"run", "conda", "shell.posix", "activate"}},
		{"pshield-conda", nil, []string{"run", "conda"}},
		{"pshield-bridge", []string{"x"}, []string{"x"}},  // separate binary, excluded
		{"pshield-service", []string{"x"}, []string{"x"}}, // separate binary, excluded
		{"pshield", []string{"version"}, []string{"version"}},
	}
	for _, tc := range tests {
		got := MultiCallArgs(tc.argv0, tc.args)
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("MultiCallArgs(%q, %v) = %v, want %v", tc.argv0, tc.args, got, tc.want)
		}
	}
}

func TestParseAliasesFlags(t *testing.T) {
	d := Defaults{}
	rc, gotD, tools, err := parseAliasesFlags(
		[]string{"--rc-file", "/tmp/x", "--config-dir=/c", "--share-dir", "/s", "npm", "pip"}, d)
	if err != nil {
		t.Fatal(err)
	}
	if rc != "/tmp/x" {
		t.Errorf("rc = %q, want /tmp/x", rc)
	}
	if gotD.ConfigDir != "/c" || gotD.ShareDir != "/s" {
		t.Errorf("path flags not applied: %+v", gotD)
	}
	if strings.Join(tools, ",") != "npm,pip" {
		t.Errorf("tools = %v, want [npm pip]", tools)
	}
}
