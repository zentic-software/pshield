// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runFindings writes trace to a temp log and returns reportDebugFindings'
// output for the given rw/ro mount lists.
func runFindings(t *testing.T, trace string, rw, ro []string) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "trace.log")
	if err := os.WriteFile(logPath, []byte(trace), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	reportDebugFindings(&out, logPath, rw, ro, nil, nil)
	return out.String()
}

func TestReportDebugFindings_LargeFileVariantsAreParsed(t *testing.T) {
	// A path that exists on every Linux host and lies outside the ephemeral
	// /tmp, /run, /proc, /dev, so an ENOENT read of it counts as a missing ro
	// mount (independent of where the checkout lives).
	const hostFile = "/etc"
	trace := strings.Join([]string{
		`10 open64("/outside/open64", O_WRONLY|O_CREAT) = 3`,
		`10 openat64(AT_FDCWD, "/outside/openat64", O_RDWR) = 3`,
		`10 creat64("/outside/creat64", 0644) = 3`,
		`10 openat64(AT_FDCWD, "` + hostFile + `", O_RDONLY) = -1 ENOENT`,
		`10 open64("/work/inside", O_WRONLY|O_CREAT) = 3`,
	}, "\n") + "\n"

	out := runFindings(t, trace, []string{"/work"}, nil)

	for _, want := range []string{"/outside/open64", "/outside/openat64", "/outside/creat64", hostFile} {
		if !strings.Contains(out, want) {
			t.Errorf("findings missing %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "/work/inside") {
		t.Errorf("write under an rw mount should not be reported\n%s", out)
	}
}

func TestReportDebugFindings_ExecArgvIsNotMistakenForOpen(t *testing.T) {
	trace := strings.Join([]string{
		`11 execve("/bin/sh", ["sh", "-c", "open(\"/etc/shadow\", O_WRONLY)"])`,
		`11 posix_spawnp("sh", ["sh", "creat(\"/etc/evil\", 0644)"]) = 0 pid=12`,
	}, "\n") + "\n"

	if out := runFindings(t, trace, nil, nil); out != "" {
		t.Errorf("exec/spawn argv must not be parsed as file access; got:\n%s", out)
	}
}

func TestReportDebugFindings_Getenv(t *testing.T) {
	trace := "12 getenv(\"HOME\") = \"/home/u\"\n12 getenv(\"MISSING_VAR\") = nil\n"

	out := runFindings(t, trace, nil, nil)

	if !strings.Contains(out, "  HOME\n") {
		t.Errorf("expected HOME listed as found\n%s", out)
	}
	if !strings.Contains(out, "MISSING_VAR (not set") {
		t.Errorf("expected MISSING_VAR listed as missing\n%s", out)
	}
}
