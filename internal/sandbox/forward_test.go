// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWriteRemoveSandboxToHost(t *testing.T) {
	dir := t.TempDir()
	token := "test-token"
	sockPath := "/run/user/1000/pshield/sandbox_to_host/test-token/sandbox_to_host.sock"
	ports := []int{3000, 3100}

	if err := WriteSandboxToHost(dir, token, sockPath, ports); err != nil {
		t.Fatal(err)
	}

	gotSock, gotPorts, err := ReadForwardRegistration(dir + "/" + token + SandboxToHostExt)
	if err != nil {
		t.Fatal(err)
	}
	if gotSock != sockPath {
		t.Errorf("sockPath = %q, want %q", gotSock, sockPath)
	}
	if len(gotPorts) != 2 || gotPorts[0] != 3000 || gotPorts[1] != 3100 {
		t.Errorf("ports = %v, want [3000 3100]", gotPorts)
	}

	RemoveSandboxToHost(dir, token)
	if _, err := os.Stat(dir + "/" + token + SandboxToHostExt); !os.IsNotExist(err) {
		t.Error("forward_sandbox_to_host registration file should be removed")
	}
}

func TestRemoveSandboxToHost_Idempotent(t *testing.T) {
	dir := t.TempDir()
	RemoveSandboxToHost(dir, "nonexistent-token")
}

func TestWriteRemoveHostToSandbox(t *testing.T) {
	dir := t.TempDir()
	token := "test-token"
	sockPath := "/run/user/1000/pshield/host_to_sandbox/test-token/host_to_sandbox.sock"
	ports := []int{3000, 5432}

	if err := WriteHostToSandbox(dir, token, sockPath, ports); err != nil {
		t.Fatal(err)
	}

	gotSock, gotPorts, err := ReadForwardRegistration(dir + "/" + token + HostToSandboxExt)
	if err != nil {
		t.Fatal(err)
	}
	if gotSock != sockPath {
		t.Errorf("sockPath = %q, want %q", gotSock, sockPath)
	}
	if len(gotPorts) != 2 || gotPorts[0] != 3000 || gotPorts[1] != 5432 {
		t.Errorf("ports = %v, want [3000 5432]", gotPorts)
	}

	RemoveHostToSandbox(dir, token)
	if _, err := os.Stat(dir + "/" + token + HostToSandboxExt); !os.IsNotExist(err) {
		t.Error("forward_host_to_sandbox registration file should be removed")
	}
}

func TestRemoveHostToSandbox_Idempotent(t *testing.T) {
	dir := t.TempDir()
	RemoveHostToSandbox(dir, "nonexistent-token")
}

func TestListSandboxToHost_OldestFirst(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	for _, r := range []struct {
		token string
		age   time.Duration
	}{{"b-mid", 2 * time.Second}, {"a-new", 0}, {"c-old", 3 * time.Second}, {"a-mid", 2 * time.Second}} {
		if err := WriteSandboxToHost(dir, r.token, "/s.sock", []int{3000}); err != nil {
			t.Fatal(err)
		}
		at := now.Add(-r.age)
		if err := os.Chtimes(filepath.Join(dir, r.token+SandboxToHostExt), at, at); err != nil {
			t.Fatal(err)
		}
	}
	// Not registrations: a temp file and another kind of run file. Then a
	// registration that does not parse.
	os.WriteFile(filepath.Join(dir, ".tmp-x"+SandboxToHostExt), []byte("/s.sock\n1\n"), 0o600) //nolint:errcheck
	os.WriteFile(filepath.Join(dir, "x"+HostToSandboxExt), []byte("/s.sock\n1\n"), 0o600)      //nolint:errcheck
	os.WriteFile(filepath.Join(dir, "bad"+SandboxToHostExt), []byte("only-one-line"), 0o600)   //nolint:errcheck

	runs, err := ListSandboxToHost(dir)
	if err != nil {
		t.Fatal(err)
	}
	// "bad" stays listed, with Err set, so a reader does not take a failed
	// read for an ended run.
	var got []string
	for _, r := range runs {
		if (r.Err != nil) != (r.Token == "bad") {
			t.Errorf("%s: Err = %v", r.Token, r.Err)
		}
		if r.Token != "bad" {
			got = append(got, r.Token)
		}
	}
	if len(runs) != 5 {
		t.Errorf("got %d runs, want 5 (4 good, 1 bad)", len(runs))
	}
	if want := "c-old a-mid b-mid a-new"; strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

func TestWriteSandboxToHost_LeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	if err := WriteSandboxToHost(dir, "tok", "/s.sock", []int{3000}); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "tok"+SandboxToHostExt {
		t.Errorf("entries = %v, want only tok%s", entries, SandboxToHostExt)
	}
}

func TestReadForwardRegistration_ErrorOmitsToken(t *testing.T) {
	dir := t.TempDir()
	token := "secret-token-value"
	if _, _, err := ReadForwardRegistration(filepath.Join(dir, token+SandboxToHostExt)); err == nil || strings.Contains(err.Error(), token) {
		t.Errorf("missing file: err = %v, want an error without the token", err)
	}
	os.WriteFile(filepath.Join(dir, token+SandboxToHostExt), []byte("x"), 0o600) //nolint:errcheck
	if _, _, err := ReadForwardRegistration(filepath.Join(dir, token+SandboxToHostExt)); err == nil || strings.Contains(err.Error(), token) {
		t.Errorf("bad file: err = %v, want an error without the token", err)
	}
}
