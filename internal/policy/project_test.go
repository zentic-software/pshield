// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"strings"
	"testing"
	"time"
)

func projectCfg() *Config {
	return &Config{
		Filesystem: FilesystemConfig{
			RW: Mounts("$PWD", "{project_root|$PWD}/.pshield-local", "{project_root}/only-in-a-workspace"),
			RO: Mounts("{project_root|$PWD}"),
		},
		Environment: EnvironmentConfig{Overwrite: map[string]string{
			"GOBIN":  "{project_root|$PWD}/.pshield-local/bin",
			"PATH":   `{project_root|$PWD}/.pshield-local/bin:{{ env "PSHIELD_T_PATH" }}`,
			"ROOTED": "{project_root}/x",
			"PLAIN":  "1",
		}},
	}
}

func render(t *testing.T, cfg *Config) map[string]string {
	t.Helper()
	t.Setenv("PSHIELD_T_PATH", "/usr/bin")
	got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestResolveProjectPaths_Workspace(t *testing.T) {
	cfg := projectCfg()
	if notes := ResolveProjectPaths(cfg, "/w/root", "/w/root/sub"); len(notes) != 0 {
		t.Errorf("notes = %v", notes)
	}
	rw := cfg.Filesystem.RW
	if len(rw) != 3 || rw[1].Host != "/w/root/.pshield-local" || rw[1].Sandbox != rw[1].Host ||
		rw[1].ProjectBase != "/w/root" || rw[1].ProjectRel != ".pshield-local" || rw[2].Host != "/w/root/only-in-a-workspace" {
		t.Errorf("rw = %+v", rw)
	}
	if rw[0].ProjectBase != "" {
		t.Error("$PWD is not a project mount")
	}
	if ro := cfg.Filesystem.RO[0]; ro.Host != "/w/root" || ro.ProjectBase != "/w/root" || ro.ProjectRel != "" {
		t.Errorf("ro = %+v", ro)
	}
	got := render(t, cfg)
	for k, want := range map[string]string{
		"GOBIN":  "/w/root/.pshield-local/bin",
		"PATH":   "/w/root/.pshield-local/bin:/usr/bin",
		"ROOTED": "/w/root/x",
		"PLAIN":  "1",
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
}

// Outside a workspace {project_root|$PWD} is the working directory, and a
// plain {project_root} mount or variable is left out with a note.
func TestResolveProjectPaths_NoWorkspace(t *testing.T) {
	cfg := projectCfg()
	notes := ResolveProjectPaths(cfg, "", "/home/u/proj")
	if len(notes) != 2 || !strings.Contains(notes[0], "only-in-a-workspace") || !strings.Contains(notes[1], "ROOTED") {
		t.Errorf("notes = %q", notes)
	}
	if rw := cfg.Filesystem.RW; len(rw) != 2 || rw[1].Host != "/home/u/proj/.pshield-local" || rw[1].ProjectBase != "/home/u/proj" {
		t.Errorf("rw = %+v", rw)
	}
	got := render(t, cfg)
	if _, ok := got["ROOTED"]; ok || got["GOBIN"] != "/home/u/proj/.pshield-local/bin" {
		t.Errorf("got %v", got)
	}
}

// A path goes into a value as a template literal: braces or quotes in a
// directory name are not template syntax.
func TestResolveProjectPaths_PathIsLiteral(t *testing.T) {
	cfg := &Config{Environment: EnvironmentConfig{Overwrite: map[string]string{"D": "{project_root|$PWD}/bin"}}}
	ResolveProjectPaths(cfg, "", `/p/{{ env "HOME" }}/"q"`)
	if got := render(t, cfg)["D"]; got != `/p/{{ env "HOME" }}/"q"/bin` {
		t.Errorf("D = %q", got)
	}
}
