// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

// mountTriples returns the bwrap mount args as "flag src dst" strings, in order.
func mountTriples(args []string) []string {
	var out []string
	for i := 0; i+2 < len(args); i++ {
		switch args[i] {
		case "--bind", "--ro-bind", "--dev-bind":
			out = append(out, args[i]+" "+args[i+1]+" "+args[i+2])
			i += 2
		}
	}
	return out
}

// assertSequence checks that want appears in got in order (not necessarily
// adjacent).
func assertSequence(t *testing.T, got, want []string) {
	t.Helper()
	i := 0
	for _, g := range got {
		if i < len(want) && g == want[i] {
			i++
		}
	}
	if i != len(want) {
		t.Errorf("mount sequence missing %q\ngot:\n  %s", want[i], strings.Join(got, "\n  "))
	}
}

func buildWithProtected(t *testing.T, fs policy.FilesystemConfig, protected ...string) ([]string, error) {
	t.Helper()
	opts := makeOpts(t)
	for _, p := range protected {
		opts.Protected = append(opts.Protected, Protected{Dir: p})
	}
	return BuildBwrapArgs(&policy.Config{Filesystem: fs}, opts, "/usr/bin/true", nil)
}

func TestProtect_PinsChainUnderWritableAncestor(t *testing.T) {
	a := realTempDir(t)
	p := filepath.Join(a, "x", "B", ".pshield")
	args, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{{Host: a, Sandbox: a}}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + a + " " + a,
		"--bind " + a + "/x " + a + "/x",
		"--bind " + a + "/x/B " + a + "/x/B",
		"--ro-bind " + p + " " + p,
	})
	// Missing protected directory is created so the tool cannot plant one.
	if info, err := os.Stat(p); err != nil || !info.IsDir() {
		t.Errorf("protected dir %s not created: %v", p, err)
	}
}

func TestProtect_RemapPinsAtSandboxLocation(t *testing.T) {
	a := realTempDir(t)
	p := filepath.Join(a, "B", ".pshield")
	args, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{{Host: a, Sandbox: "/work"}}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + a + " /work",
		"--bind " + a + "/B /work/B",
		"--ro-bind " + p + " /work/B/.pshield",
	})
}

func TestProtect_RepinsAfterEachCoveringMount(t *testing.T) {
	// rw $HOME then rw $PWD: the second mount shadows the first one's pins
	// below it, so the chain is pinned again after it.
	home := realTempDir(t)
	pwd := filepath.Join(home, "proj")
	p := filepath.Join(pwd, "B", ".pshield")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	args, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{
		{Host: home, Sandbox: home},
		{Host: pwd, Sandbox: pwd},
	}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + home + " " + home,
		"--bind " + pwd + " " + pwd,
		"--bind " + pwd + "/B " + pwd + "/B",
		"--ro-bind " + p + " " + p,
		"--bind " + pwd + " " + pwd,
		"--bind " + pwd + "/B " + pwd + "/B",
		"--ro-bind " + p + " " + p,
	})
}

func TestProtect_DevBindPinsWithDevBind(t *testing.T) {
	a := realTempDir(t)
	p := filepath.Join(a, "B", ".pshield")
	args, err := buildWithProtected(t, policy.FilesystemConfig{DevBind: []policy.Mount{{Host: a, Sandbox: a}}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--dev-bind " + a + "/B " + a + "/B",
		"--ro-bind " + p + " " + p,
	})
}

func TestProtect_RWAppendPins(t *testing.T) {
	a := realTempDir(t)
	p := filepath.Join(a, "B", ".pshield")
	opts := makeOpts(t)
	opts.RWAppend = []string{a}
	opts.Protected = []Protected{{Dir: p}}
	args, err := BuildBwrapArgs(&policy.Config{}, opts, "/usr/bin/true", nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + a + " " + a,
		"--bind " + a + "/B " + a + "/B",
		"--ro-bind " + p + " " + p,
	})
}

func TestProtect_MountOfProtectedDirItselfIsReadOnly(t *testing.T) {
	p := filepath.Join(realTempDir(t), ".pshield")
	args, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{{Host: p, Sandbox: p}}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + p + " " + p,
		"--ro-bind " + p + " " + p,
	})
}

func TestProtect_WritableMountInsideProtectedIsError(t *testing.T) {
	p := filepath.Join(realTempDir(t), ".pshield")
	inner := filepath.Join(p, "sub")
	_, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{{Host: inner, Sandbox: "/elsewhere"}}}, p)
	if err == nil || !strings.Contains(err.Error(), "protected directory") {
		t.Errorf("rw mount inside a protected dir: err = %v, want protected-directory error", err)
	}
}

func TestProtect_ReadOnlyAndUnrelatedMountsUntouched(t *testing.T) {
	a := realTempDir(t)
	other := realTempDir(t)
	p := filepath.Join(a, "B", ".pshield")
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
	args, err := buildWithProtected(t, policy.FilesystemConfig{
		RO: []policy.Mount{{Host: a, Sandbox: a}},
		RW: []policy.Mount{{Host: other, Sandbox: other}},
	}, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mountTriples(args) {
		if strings.Contains(m, a+"/B") {
			t.Errorf("unexpected pin under a read-only mount: %s", m)
		}
	}
}

func TestProtect_SymlinkedMountSourceComparedByRealPath(t *testing.T) {
	a := realTempDir(t)
	p := filepath.Join(a, "B", ".pshield")
	link := filepath.Join(realTempDir(t), "link")
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	args, err := buildWithProtected(t, policy.FilesystemConfig{RW: []policy.Mount{{Host: link, Sandbox: link}}}, p)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + a + " " + link, // bwrap gets the resolved source too
		"--bind " + a + "/B " + link + "/B",
		"--ro-bind " + p + " " + link + "/B/.pshield",
	})
}

// A registered workspace whose root is gone is never recreated: a run whose
// writable mount covers it is refused, since the tool could create the root
// and plant a config the next run there would trust.
func TestProtect_MissingWorkspaceRootIsError(t *testing.T) {
	a := realTempDir(t)
	root := filepath.Join(a, "moved-away")
	opts := makeOpts(t)
	opts.Protected = []Protected{{Dir: filepath.Join(root, ".pshield"), Workspace: true}}
	_, err := BuildBwrapArgs(&policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: a, Sandbox: a}},
	}}, opts, "/usr/bin/true", nil)
	var stale *StaleWorkspaceError
	if !errors.As(err, &stale) || stale.Root != root {
		t.Fatalf("err = %v, want a StaleWorkspaceError for %s", err, root)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("stale workspace root %s was created (lstat err %v)", root, err)
	}
}

// A dangling symlink at the root counts as missing: creating .pshield
// through it would create the link's target.
func TestProtect_DanglingWorkspaceRootIsError(t *testing.T) {
	a := realTempDir(t)
	target := filepath.Join(realTempDir(t), "gone")
	root := filepath.Join(a, "ws")
	if err := os.Symlink(target, root); err != nil {
		t.Fatal(err)
	}
	opts := makeOpts(t)
	opts.Protected = []Protected{{Dir: ProtectedDir(filepath.Join(root, ".pshield")), Workspace: true}}
	_, err := BuildBwrapArgs(&policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: a, Sandbox: a}},
	}}, opts, "/usr/bin/true", nil)
	var stale *StaleWorkspaceError
	if !errors.As(err, &stale) {
		t.Fatalf("err = %v, want a StaleWorkspaceError", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Errorf("symlink target %s was created (lstat err %v)", target, err)
	}
}

// A missing stale root that no writable mount covers does not stop the run.
func TestProtect_UnreachableMissingWorkspaceRootIgnored(t *testing.T) {
	other := realTempDir(t)
	root := filepath.Join(realTempDir(t), "unplugged")
	opts := makeOpts(t)
	opts.Protected = []Protected{{Dir: filepath.Join(root, ".pshield"), Workspace: true}}
	if _, err := BuildBwrapArgs(&policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: other, Sandbox: other}},
	}}, opts, "/usr/bin/true", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Errorf("unreachable root %s was created (lstat err %v)", root, err)
	}
}

// An existing workspace root without .pshield gets one, pinned and ro-bound.
func TestProtect_WorkspaceDirCreatedInExistingRoot(t *testing.T) {
	a := realTempDir(t)
	root := filepath.Join(a, "ws")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, ".pshield")
	opts := makeOpts(t)
	opts.Protected = []Protected{{Dir: p, Workspace: true}}
	args, err := BuildBwrapArgs(&policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: a, Sandbox: a}},
	}}, opts, "/usr/bin/true", nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSequence(t, mountTriples(args), []string{
		"--bind " + a + " " + a,
		"--bind " + root + " " + root,
		"--ro-bind " + p + " " + p,
	})
	if info, err := os.Stat(p); err != nil || !info.IsDir() {
		t.Errorf("protected dir %s not created: %v", p, err)
	}
}
