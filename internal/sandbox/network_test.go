// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWriteReadNetworkPolicy_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	tok := "tok-1"
	in := []string{"registry.npmjs.org", "10.0.0.0/8", "*.example.com"}

	if err := WriteNetworkPolicy(dir, tok, in); err != nil {
		t.Fatal(err)
	}
	got, err := ReadNetworkPolicy(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, in) {
		t.Errorf("ReadNetworkPolicy = %v, want %v", got, in)
	}
}

func TestReadNetworkPolicy_Missing(t *testing.T) {
	dir := t.TempDir()
	_, err := ReadNetworkPolicy(dir, "absent")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected ErrNotExist, got %v", err)
	}
}

func TestWriteNetworkPolicy_EmptyAllowed(t *testing.T) {
	// An empty list must produce an empty file (not no file at all).
	// The proxy uses file-existence to distinguish "intentional deny-all"
	// from "fall back to YAML".
	dir := t.TempDir()
	tok := "tok-2"
	if err := WriteNetworkPolicy(dir, tok, nil); err != nil {
		t.Fatal(err)
	}
	got, err := ReadNetworkPolicy(dir, tok)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("ReadNetworkPolicy on empty file = %v, want []", got)
	}
}

func TestRemoveNetworkPolicy(t *testing.T) {
	dir := t.TempDir()
	tok := "tok-3"
	if err := WriteNetworkPolicy(dir, tok, []string{"a.example"}); err != nil {
		t.Fatal(err)
	}
	RemoveNetworkPolicy(dir, tok)
	if _, err := ReadNetworkPolicy(dir, tok); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected ErrNotExist after remove, got %v", err)
	}
	// Idempotent.
	RemoveNetworkPolicy(dir, tok)
}

func TestProfilePath_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	if got := ReadProfilePath(dir, "tok"); got != "" {
		t.Errorf("ReadProfilePath before write = %q, want empty", got)
	}
	if err := WriteProfilePath(dir, "tok", "/etc/pshield/npm.yaml"); err != nil {
		t.Fatal(err)
	}
	if got := ReadProfilePath(dir, "tok"); got != "/etc/pshield/npm.yaml" {
		t.Errorf("ReadProfilePath = %q", got)
	}
	RemoveProfilePath(dir, "tok")
	if got := ReadProfilePath(dir, "tok"); got != "" {
		t.Errorf("ReadProfilePath after remove = %q, want empty", got)
	}
	// Idempotent.
	RemoveProfilePath(dir, "tok")
}

// "pshield run ./tool.yaml" must log where the file is, not where it was run.
func TestWriteProfilePath_MakesAbsolute(t *testing.T) {
	dir := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteProfilePath(dir, "tok", "./tool.yaml"); err != nil {
		t.Fatal(err)
	}
	if got, want := ReadProfilePath(dir, "tok"), filepath.Join(cwd, "tool.yaml"); got != want {
		t.Errorf("ReadProfilePath = %q, want %q", got, want)
	}
}
