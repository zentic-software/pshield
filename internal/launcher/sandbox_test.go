// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

// A stale $PWD must not survive into the run: "$PWD" mounts and pwd.allow
// would otherwise name different directories.
func TestPinPWD_ReplacesStaleValue(t *testing.T) {
	cwd, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	chdir(t, cwd)
	t.Setenv("PWD", t.TempDir())

	if err := pinPWD(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("PWD"); got != cwd {
		t.Errorf("PWD = %q, want the working directory %q", got, cwd)
	}
}

// A $PWD that reaches the working directory through a symlink names the same
// directory, so it is kept, as a shell would show it.
func TestPinPWD_KeepsSymlinkedPathToSameDir(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	chdir(t, real)
	t.Setenv("PWD", link)

	if err := pinPWD(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("PWD"); got != link {
		t.Errorf("PWD = %q, want %q kept", got, link)
	}
}

func TestEntrypointSpec_NoEntrypoint_UsesToolName(t *testing.T) {
	cfg := &policy.Config{}
	name, prefix := entrypointSpec(cfg, "npm")
	if name != "npm" {
		t.Errorf("name = %q, want npm", name)
	}
	if len(prefix) != 0 {
		t.Errorf("prefix = %v, want empty", prefix)
	}
}

func TestEntrypointSpec_WithEntrypoint_SplitsExecAndPrefix(t *testing.T) {
	cfg := &policy.Config{Entrypoint: []string{"bash", "-c", `nvm "$@"`, "nvm"}}
	name, prefix := entrypointSpec(cfg, "nvm")
	if name != "bash" {
		t.Errorf("name = %q, want bash", name)
	}
	want := []string{"-c", `nvm "$@"`, "nvm"}
	if len(prefix) != len(want) {
		t.Fatalf("prefix = %v, want %v", prefix, want)
	}
	for i := range want {
		if prefix[i] != want[i] {
			t.Errorf("prefix[%d] = %q, want %q", i, prefix[i], want[i])
		}
	}
}

// A single-element entrypoint names only the executable, with no fixed prefix.
func TestEntrypointSpec_SingleElement_NoPrefix(t *testing.T) {
	cfg := &policy.Config{Entrypoint: []string{"bash"}}
	name, prefix := entrypointSpec(cfg, "nvm")
	if name != "bash" {
		t.Errorf("name = %q, want bash", name)
	}
	if len(prefix) != 0 {
		t.Errorf("prefix = %v, want empty", prefix)
	}
}

func TestRemoveBusSocket(t *testing.T) {
	tests := []struct {
		name     string
		entries  []string
		busPath  string
		want     bool
		wantLeft []string
	}{
		{
			name:     "env var naming another bus",
			entries:  []string{"$PWD", "$XDG_RUNTIME_DIR/bus", "$HOME/.config"},
			busPath:  t.TempDir() + "/bus", // not where $XDG_RUNTIME_DIR/bus expands
			want:     false,
			wantLeft: []string{"$PWD", "$XDG_RUNTIME_DIR/bus", "$HOME/.config"},
		},
		{
			name:     "no match",
			entries:  []string{"$PWD", "$HOME/.config"},
			busPath:  "/run/user/1000/bus",
			want:     false,
			wantLeft: []string{"$PWD", "$HOME/.config"},
		},
		{
			name:     "literal match",
			entries:  []string{"$PWD", "/run/user/1000/bus", "$HOME/.config"},
			busPath:  "/run/user/1000/bus",
			want:     true,
			wantLeft: []string{"$PWD", "$HOME/.config"},
		},
		{
			name:     "system bus",
			entries:  []string{"/var/run/dbus/system_bus_socket", "/usr/lib"},
			busPath:  "/var/run/dbus/system_bus_socket",
			want:     true,
			wantLeft: []string{"/usr/lib"},
		},
		{
			name:     "empty list",
			entries:  nil,
			busPath:  "/run/user/1000/bus",
			want:     false,
			wantLeft: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := policy.Mounts(tt.entries...) // same-path mounts
			got := removeBusSocket(&entries, tt.busPath)
			if got != tt.want {
				t.Errorf("removeBusSocket() = %v, want %v", got, tt.want)
			}
			if got && len(entries) != len(tt.wantLeft) {
				t.Errorf("entries after removal = %v, want %v", entries, tt.wantLeft)
			}
		})
	}
}

func TestRemoveBusSocket_EnvExpansion(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")

	entries := policy.Mounts("$PWD", "$XDG_RUNTIME_DIR/bus", "$HOME/.config")
	got := removeBusSocket(&entries, "/run/user/1000/bus")
	if !got {
		t.Error("expected removeBusSocket to find $XDG_RUNTIME_DIR/bus")
	}
	if len(entries) != 2 {
		t.Errorf("expected 2 entries after removal, got %d: %v", len(entries), entries)
	}
}
