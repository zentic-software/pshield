// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A tool found on PATH through a symlink runs under that name, as it does from
// a shell: multi-call binaries (rustup's cargo, ccache's compiler links,
// busybox) choose what to do from argv[0]. The probe is linked as probe-alias.

// newAliasEnv links <dir>/probe-alias to the probe and sets up a profile of
// that name, which mounts dir too if mountDir. extra is appended to it.
func newAliasEnv(t *testing.T, mountDir bool, extra string) (e *env, dir string) {
	t.Helper()
	dir = shortTempDir(t)
	if err := os.Symlink(filepath.Join(buildDir, "probe"), filepath.Join(dir, "probe-alias")); err != nil {
		t.Fatal(err)
	}
	mounts := "    - " + buildDir + "\n"
	if mountDir {
		mounts += "    - " + dir + "\n"
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
%snetwork:
  allow: []
environment:
  allow:
    - PATH
%s`, mounts, extra)
	return newEnv(t, "probe-alias", policy, systemConfig{}), dir
}

// runAlias runs `pshield run probe-alias argv0` with dir first on PATH.
func (e *env) runAlias(t *testing.T, dir string) string {
	t.Helper()
	out, err := e.runWrap(t, runOpts{envVars: map[string]string{
		"PATH": dir + ":" + buildDir + ":" + os.Getenv("PATH"),
	}},
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"--bin-dir", buildDir,
		"run", "probe-alias", "argv0",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	return out
}

func assertAlias(t *testing.T, out, dir string) {
	t.Helper()
	probe, err := filepath.EvalSymlinks(filepath.Join(buildDir, "probe"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ARGV0 " + filepath.Join(dir, "probe-alias") + "\n", "EXE " + probe + "\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestToolPath_LinkOutsideMounts(t *testing.T) {
	// No mount covers the link, so pshield recreates it in the sandbox.
	e, dir := newAliasEnv(t, false, "")
	assertAlias(t, e.runAlias(t, dir), dir)
}

func TestToolPath_LinkInsideMount(t *testing.T) {
	// The mount shows the host's link: pshield must not create one over it.
	e, dir := newAliasEnv(t, true, "")
	assertAlias(t, e.runAlias(t, dir), dir)
}

func TestToolPath_Bypass(t *testing.T) {
	// subcommand_bypass runs the tool unsandboxed, through the same path.
	e, dir := newAliasEnv(t, false, "subcommand_bypass:\n  - '^argv0$'\n")
	assertAlias(t, e.runAlias(t, dir), dir)
	if log := e.logBytes(t); strings.Contains(log, "tool=probe-alias") {
		t.Errorf("bypass should not reach pshield-service:\n%s", log)
	}
}
