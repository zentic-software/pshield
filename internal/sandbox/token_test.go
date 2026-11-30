// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewToken_Uniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		tok, err := NewToken()
		if err != nil {
			t.Fatal(err)
		}
		if seen[tok] {
			t.Fatalf("duplicate token generated: %q", tok)
		}
		seen[tok] = true
	}
}

func TestNewToken_Format(t *testing.T) {
	tok, err := NewToken()
	if err != nil {
		t.Fatal(err)
	}
	// Should be hex groups separated by dashes: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	parts := strings.Split(tok, "-")
	if len(parts) != 5 {
		t.Errorf("expected 5 dash-separated parts, got %d: %q", len(parts), tok)
	}
}

func TestWriteRemoveToken(t *testing.T) {
	dir := t.TempDir()
	tok := "test-token-abc"

	if err := WriteToken(dir, tok, "npm"); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(dir + "/" + tok)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "npm" {
		t.Errorf("token file content = %q, want %q", data, "npm")
	}

	RemoveToken(dir, tok)
	if _, err := os.Stat(dir + "/" + tok); !os.IsNotExist(err) {
		t.Error("token file should be removed")
	}
}

func TestRemoveToken_Idempotent(t *testing.T) {
	dir := t.TempDir()
	RemoveToken(dir, "nonexistent-token")
}

// The run ID is stable for a token, differs between tokens, and does not
// contain any part of the token it names.
func TestRunID(t *testing.T) {
	tok, _ := NewToken()
	id := RunID(tok)
	if len(id) != 16 || id != RunID(tok) || id == RunID(tok+"x") {
		t.Errorf("RunID(%q) = %q", tok, id)
	}
	if LogRunID(tok) != id[:8] {
		t.Errorf("LogRunID = %q, not a prefix of %q", LogRunID(tok), id)
	}
	for _, part := range strings.Split(tok, "-") {
		if len(part) >= 4 && strings.Contains(id, part) {
			t.Errorf("RunID %q contains token part %q", id, part)
		}
	}
}

// Every file of a run in tokenDir is named by its token, a secret: an error
// about one must not carry the token, whichever operation failed.
func TestRunFileErrors_CarryNoToken(t *testing.T) {
	const token = "secret-token-4f2a9c"
	// in makes each name a directory in a fresh tokenDir (a non-empty one,
	// so a rename over it fails too).
	in := func(t *testing.T, names ...string) string {
		dir := t.TempDir()
		for _, n := range names {
			if err := os.MkdirAll(filepath.Join(dir, n, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	lease := Lease{Launcher: ProcID{PID: 1, Start: 1}}
	cases := map[string]func(t *testing.T) error{
		"WriteToken": func(t *testing.T) error { return WriteToken(in(t, token), token, "npm") },
		"WriteNetworkPolicy": func(t *testing.T) error {
			return WriteNetworkPolicy(in(t, token+NetworkExt), token, []string{"a.example"})
		},
		"ReadNetworkPolicy": func(t *testing.T) error {
			_, err := ReadNetworkPolicy(in(t, token+NetworkExt), token)
			return err
		},
		"WriteProfilePath": func(t *testing.T) error {
			return WriteProfilePath(in(t, token+ProfileExt), token, "/etc/pshield/npm.yaml")
		},
		"WriteLease temp file": func(t *testing.T) error {
			return WriteLease(in(t, ".tmp-"+token+LeaseExt), token, lease)
		},
		"WriteLease rename": func(t *testing.T) error { return WriteLease(in(t, token+LeaseExt), token, lease) },
		"ReadLease": func(t *testing.T) error {
			_, err := ReadLease(in(t, token+LeaseExt), token)
			return err
		},
		"ReadLease malformed": func(t *testing.T) error {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, token+LeaseExt), []byte("launcher x y\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ReadLease(dir, token)
			return err
		},
		"ReadLease no launcher": func(t *testing.T) error {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, token+LeaseExt), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := ReadLease(dir, token)
			return err
		},
		"WriteSandboxToHost temp file": func(t *testing.T) error {
			return WriteSandboxToHost(in(t, ".tmp-"+token+SandboxToHostExt), token, "/s.sock", []int{3000})
		},
		"WriteHostToSandbox rename": func(t *testing.T) error {
			return WriteHostToSandbox(in(t, token+HostToSandboxExt), token, "/s.sock", []int{3000})
		},
		"ReadForwardRegistration": func(t *testing.T) error {
			_, _, err := ReadForwardRegistration(filepath.Join(in(t, token+SandboxToHostExt), token+SandboxToHostExt))
			return err
		},
	}
	for name, op := range cases {
		t.Run(name, func(t *testing.T) {
			err := op(t)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("error carries the token: %v", err)
			}
		})
	}
}
