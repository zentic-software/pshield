// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

// tree creates files (content "#!") and symlinks ("-> target") under base.
func tree(t *testing.T, base string, entries map[string]string) {
	t.Helper()
	for name, spec := range entries {
		p := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(spec, "-> "); ok {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if spec == "dir" {
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte(spec), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// commandOf returns what bwrap runs: the first word after the last "--".
func commandOf(args []string) string {
	for j := len(args) - 1; j >= 0; j-- {
		if args[j] == "--" {
			return args[j+1]
		}
	}
	return ""
}

// symlinkOps returns the --symlink operations in args as "target link".
func symlinkOps(args []string) []string {
	var out []string
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--symlink" {
			out = append(out, args[i+1]+" "+args[i+2])
		}
	}
	return out
}

// same is a same-path mount, as the YAML loader makes it.
func same(p string) policy.Mount { return policy.Mount{Host: p, Sandbox: p} }

func buildWithToolPath(t *testing.T, cfg *policy.Config, opts Options, toolPath, realBinary string) []string {
	t.Helper()
	opts.ToolPath = toolPath
	args, err := BuildBwrapArgs(cfg, opts, realBinary, []string{"build"})
	if err != nil {
		t.Fatal(err)
	}
	return args
}

func TestToolPathLinks_LinkOutsideMounts(t *testing.T) {
	// cargo -> rustup in a directory no mount covers: only rustup is bound,
	// so the link is recreated and the tool runs through it.
	base := realTempDir(t)
	tree(t, base, map[string]string{"bin/rustup": "#!", "bin/cargo": "-> rustup"})
	cargo, rustup := base+"/bin/cargo", base+"/bin/rustup"

	args := buildWithToolPath(t, &policy.Config{}, makeOpts(t), cargo, rustup)
	if got := commandOf(args); got != cargo {
		t.Errorf("command = %q, want %q", got, cargo)
	}
	if got, want := symlinkOps(args), []string{"rustup " + cargo}; !slices.Equal(got, want) {
		t.Errorf("symlinks = %q, want %q", got, want)
	}
	if !strings.Contains(strings.Join(args, " "), "--ro-bind "+rustup+" "+rustup) {
		t.Errorf("the resolved binary must still be bound: %v", args)
	}
	if args[len(args)-1] != "build" {
		t.Errorf("tool args lost: %v", args)
	}
}

func TestToolPathLinks_LinkInsideMount(t *testing.T) {
	// The mount already shows the host's link: nothing to create, and a
	// --symlink over it would make bwrap fail.
	base := realTempDir(t)
	tree(t, base, map[string]string{"bin/rustup": "#!", "bin/cargo": "-> rustup"})
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: []policy.Mount{same(base + "/bin")}}}

	args := buildWithToolPath(t, cfg, makeOpts(t), base+"/bin/cargo", base+"/bin/rustup")
	if got := commandOf(args); got != base+"/bin/cargo" {
		t.Errorf("command = %q, want the link", got)
	}
	if got := symlinkOps(args); len(got) != 0 {
		t.Errorf("unexpected symlinks %q", got)
	}
}

func TestToolPathLinks_ChainThroughLinkedDir(t *testing.T) {
	// bin/tool -> ../apps/current/bin/tool, apps/current -> v2: every hop
	// is recreated, the directory link included.
	base := realTempDir(t)
	tree(t, base, map[string]string{
		"apps/v2/bin/tool": "#!",
		"apps/current":     "-> v2",
		"bin/tool":         "-> ../apps/current/bin/tool",
	})

	args := buildWithToolPath(t, &policy.Config{}, makeOpts(t), base+"/bin/tool", base+"/apps/v2/bin/tool")
	if got := commandOf(args); got != base+"/bin/tool" {
		t.Errorf("command = %q, want the link", got)
	}
	want := []string{"../apps/current/bin/tool " + base + "/bin/tool", "v2 " + base + "/apps/current"}
	if got := symlinkOps(args); !slices.Equal(got, want) {
		t.Errorf("symlinks = %q, want %q", got, want)
	}
}

func TestToolPathLinks_AbsoluteTarget(t *testing.T) {
	base := realTempDir(t)
	tree(t, base, map[string]string{"opt/tool": "#!", "bin/tool": "-> " + base + "/opt/tool"})

	args := buildWithToolPath(t, &policy.Config{}, makeOpts(t), base+"/bin/tool", base+"/opt/tool")
	if got := commandOf(args); got != base+"/bin/tool" {
		t.Errorf("command = %q, want the link", got)
	}
	if got, want := symlinkOps(args), []string{base + "/opt/tool " + base + "/bin/tool"}; !slices.Equal(got, want) {
		t.Errorf("symlinks = %q, want %q", got, want)
	}
}

func TestToolPathLinks_LinkedDirBoundAsItself(t *testing.T) {
	// Merged /usr: bin -> usr/bin, both in ro_append. bwrap binds bin as
	// the directory it resolves to, so bin/tool reaches the same file.
	base := realTempDir(t)
	tree(t, base, map[string]string{"usr/bin/tool": "#!", "bin": "-> usr/bin"})
	opts := makeOpts(t)
	opts.ROAppend = []string{base + "/bin", base + "/usr"}

	args := buildWithToolPath(t, &policy.Config{}, opts, base+"/bin/tool", base+"/usr/bin/tool")
	if got := commandOf(args); got != base+"/bin/tool" {
		t.Errorf("command = %q, want the link", got)
	}
	if got := symlinkOps(args); len(got) != 0 {
		t.Errorf("unexpected symlinks %q", got)
	}
}

func TestToolPathLinks_FallsBack(t *testing.T) {
	base := realTempDir(t)
	tree(t, base, map[string]string{
		"bin/rustup":   "#!",
		"bin/cargo":    "-> rustup",
		"other/cargo":  "#!",
		"loop/a":       "-> b",
		"loop/b":       "-> a",
		"empty/x":      "dir",
		"via/cargo":    "-> ../empty/x/../../bin/rustup",
		"stale/cargo":  "-> ../other/cargo",
		"masked/cargo": "-> rustup",
	})
	rustup := base + "/bin/rustup"

	cases := []struct {
		name     string
		cfg      *policy.Config
		toolPath string
		binary   string
	}{
		{name: "no tool path", cfg: &policy.Config{}, toolPath: "", binary: rustup},
		{name: "not a link", cfg: &policy.Config{}, toolPath: rustup, binary: rustup},
		{name: "relative", cfg: &policy.Config{}, toolPath: "bin/cargo", binary: rustup},
		{
			// A remap puts another directory where the link was: the path
			// reaches a different file.
			name:     "masked by a remap",
			cfg:      &policy.Config{Filesystem: policy.FilesystemConfig{RO: []policy.Mount{{Host: base + "/other", Sandbox: base + "/bin"}}}},
			toolPath: base + "/bin/cargo", binary: rustup,
		},
		{
			name:     "reaches another file",
			cfg:      &policy.Config{Filesystem: policy.FilesystemConfig{RO: []policy.Mount{same(base + "/other")}}},
			toolPath: base + "/stale/cargo", binary: rustup,
		},
		{name: "loop", cfg: &policy.Config{}, toolPath: base + "/loop/a", binary: rustup},
		{
			// empty/x is never created in the sandbox, so "x/.." fails there.
			name: "through a directory that is not there", cfg: &policy.Config{},
			toolPath: base + "/via/cargo", binary: rustup,
		},
		{
			// The link's own target is gone (masked/rustup does not exist).
			name: "dangling", cfg: &policy.Config{}, toolPath: base + "/masked/cargo", binary: rustup,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := buildWithToolPath(t, c.cfg, makeOpts(t), c.toolPath, c.binary)
			if got := commandOf(args); got != c.binary {
				t.Errorf("command = %q, want the resolved binary %q", got, c.binary)
			}
			if got := symlinkOps(args); len(got) != 0 {
				t.Errorf("unexpected symlinks %q", got)
			}
		})
	}
}

func TestToolPathLinks_UnknownOption(t *testing.T) {
	base := realTempDir(t)
	tree(t, base, map[string]string{"bin/rustup": "#!", "bin/cargo": "-> rustup"})
	args := []string{"--chdir", "/", "--ro-bind", base + "/bin/rustup", base + "/bin/rustup"}
	if _, ok := toolPathLinks(args, base+"/bin/cargo", base+"/bin/rustup"); ok {
		t.Error("an option the model does not know must make it give up")
	}
}

func TestToolPathLinks_ModelsEveryOption(t *testing.T) {
	// Every option BuildBwrapArgs can emit must be in bwrapOps, or the tool
	// silently runs by its resolved path again.
	dir := realTempDir(t)
	tree(t, dir, map[string]string{
		"rw/x": "dir", "ro/x": "dir", "dev/x": "dir", "rwa/x": "dir", "roa/x": "dir",
		"passwd": "x", "group": "x", "content": "x", "dbus": "x", "sys": "x",
		"s2h/x": "dir", "h2s/x": "dir", "actions/x": "dir", "udp": "x", "trace.so": "x",
	})
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW:      []policy.Mount{same(dir + "/rw")},
			RO:      []policy.Mount{same(dir + "/ro")},
			DevBind: []policy.Mount{same(dir + "/dev")},
		},
		Environment: policy.EnvironmentConfig{Allow: []string{"PATH"}},
	}
	opts := makeOpts(t)
	opts.RWAppend = []string{dir + "/rwa"}
	opts.ROAppend = []string{dir + "/roa"}
	opts.Protected = []Protected{{Dir: dir + "/rw/.pshield"}}
	opts.PasswdFile, opts.GroupFile = dir+"/passwd", dir+"/group"
	opts.ContentFiles = []ContentFile{{Host: dir + "/content", Sandbox: "/etc/content"}}
	opts.DBusSessionSocket, opts.DBusSystemSocket = dir+"/dbus", dir+"/sys"
	opts.SandboxToHostDirOnHost, opts.SandboxToHostDirInSandbox = dir+"/s2h", "/run/pshield/s2h"
	opts.HostToSandboxDirOnHost, opts.HostToSandboxDirInSandbox = dir+"/h2s", "/run/pshield/h2s"
	opts.HostToSandboxPorts = []int{8080}
	opts.ActionsDirOnHost, opts.ActionsDirInSandbox = dir+"/actions", "/run/pshield/actions"
	opts.UDPSockHost, opts.UDPSockSandbox = dir+"/udp", "/run/pshield/udp.sock"
	opts.TraceLibrary = dir + "/trace.so"
	opts.EnvOverwrites = map[string]string{"A": "b"}
	opts.Debug = true

	for _, share := range [][]string{nil, {"net", "pid", "uts", "ipc"}} {
		cfg.Share = share
		args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := parseOps(args); !ok {
			t.Errorf("share %v: parseOps cannot read %v", share, args)
		}
	}
}
