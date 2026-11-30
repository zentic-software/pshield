// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/sandbox"
)

const sleeperEnv = "PSHIELD_REAP_TEST_SLEEPER"

// Logs carry the run ID, never the token.
var (
	runTok    = sandbox.LogRunID("tok")
	runForged = sandbox.LogRunID("forged")
)

// TestMain doubles as a stand-in sandbox init: a process the reaper must kill.
func TestMain(m *testing.M) {
	if os.Getenv(sleeperEnv) != "" {
		time.Sleep(time.Hour)
		return
	}
	os.Exit(m.Run())
}

// deadLauncher names this process with a wrong start time: a launcher whose
// PID has been recycled, i.e. gone.
func deadLauncher(t *testing.T) sandbox.ProcID {
	t.Helper()
	self, err := sandbox.SelfProcID()
	if err != nil {
		t.Fatal(err)
	}
	return sandbox.ProcID{PID: self.PID, Start: self.Start + 1}
}

// A run whose launcher is gone is revoked: its token stops validating at
// once, and Reap kills the sandbox, closes the run's tunnels, removes every
// file of the run, and logs REVOKED.
func TestReap_RevokesRunOfDeadLauncher(t *testing.T) {
	h, logs := logHandler(t, "", "tok", "npm", nil)
	exe, _ := os.Executable()
	sleeper := exec.Command(exe)
	sleeper.Env = append(os.Environ(), sleeperEnv+"=1")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer sleeper.Process.Kill()      //nolint:errcheck
	time.Sleep(50 * time.Millisecond) // let it exec
	init, err := sandbox.ReadProcID(sleeper.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if !h.validateToken("tok", "npm") {
		t.Fatal("token of a live launcher rejected")
	}
	if err := sandbox.WriteLease(h.TokenDir, "tok", sandbox.Lease{Launcher: deadLauncher(t), Sandbox: init}); err != nil {
		t.Fatal(err)
	}
	if h.validateToken("tok", "npm") {
		t.Error("token of a dead launcher accepted")
	}

	writeFile(t, h.TokenDir, "tok"+sandbox.NetworkExt, "tcp://example.com:443\n")
	writeFile(t, h.TokenDir, "tok"+sandbox.SandboxToHostExt, "/sock\n3000\n")
	runDir := filepath.Dir(h.TokenDir)
	for _, d := range runDirs {
		os.MkdirAll(filepath.Join(runDir, d, sandbox.RunID("tok")), 0o700) //nolint:errcheck
	}
	client, other := net.Pipe()
	defer other.Close()
	h.track("tok", client)
	writeFile(t, h.TokenDir, "live", "pip")
	writeLease(t, h.TokenDir, "live")

	h.Reap()

	done := make(chan error, 1)
	go func() { done <- sleeper.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("sandbox init exited cleanly, want killed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sandbox init not killed")
	}
	if _, err := client.Write([]byte("x")); err == nil {
		t.Error("the run's tunnel is still open")
	}
	entries, _ := os.ReadDir(h.TokenDir)
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if strings.Join(left, " ") != "live live.lease" {
		t.Errorf("token dir after Reap = %v, want only the live run", left)
	}
	for _, d := range runDirs {
		if _, err := os.Stat(filepath.Join(runDir, d, sandbox.RunID("tok"))); err == nil {
			t.Errorf("%s/<run ID> not removed", d)
		}
	}
	if !strings.Contains(logs.String(), "REVOKED tool=npm run="+runTok+" host=- detail=launcher_gone killed=1 closed=1") {
		t.Errorf("no REVOKED line:\n%s", logs.String())
	}
	if !h.validateToken("live", "pip") {
		t.Error("a live run was revoked")
	}
}

// Files of a run without a lease (a crash during cleanup) are removed
// without a REVOKED line; a lease being written (".tmp-...") is left alone.
func TestReap_RemovesLeaselessLeftovers(t *testing.T) {
	h, logs := logHandler(t, "", "", "npm", nil)
	writeFile(t, h.TokenDir, "old"+sandbox.NetworkExt, "x\n")
	writeFile(t, h.TokenDir, ".tmp-new"+sandbox.LeaseExt, "launcher 1 2\n")
	h.Reap()
	entries, _ := os.ReadDir(h.TokenDir)
	if len(entries) != 1 || entries[0].Name() != ".tmp-new"+sandbox.LeaseExt {
		t.Errorf("token dir after Reap = %v", entries)
	}
	if strings.Contains(logs.String(), "REVOKED") {
		t.Errorf("leftovers logged as REVOKED:\n%s", logs.String())
	}
}

// startSleeper starts a stand-in sandbox process and returns it with its
// identity.
func startSleeper(t *testing.T) (*exec.Cmd, sandbox.ProcID) {
	t.Helper()
	exe, _ := os.Executable()
	c := exec.Command(exe)
	c.Env = append(os.Environ(), sleeperEnv+"=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill() }) //nolint:errcheck
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if id, err := sandbox.ReadProcID(c.Process.Pid); err == nil {
			return c, id
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("sleeper never started")
	return nil, sandbox.ProcID{}
}

// The lease's other entries are killed too: bwrap, recorded before the init
// is known (a pshield killed in between has no init in its lease), and
// processes pshield adopted after a share: [pid] Ctrl-C, which the dead init
// no longer leads to.
func TestReap_KillsBwrapAndAdopted(t *testing.T) {
	h, logs := logHandler(t, "", "tok", "npm", nil)
	bwrap, bwrapID := startSleeper(t)
	tool, toolID := startSleeper(t)
	lease := sandbox.Lease{Launcher: deadLauncher(t), Bwrap: bwrapID, Adopted: []sandbox.ProcID{toolID}}
	if err := sandbox.WriteLease(h.TokenDir, "tok", lease); err != nil {
		t.Fatal(err)
	}
	h.Reap()
	for name, c := range map[string]*exec.Cmd{"bwrap": bwrap, "adopted tool": tool} {
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s exited cleanly, want killed", name)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s not killed", name)
		}
	}
	if !strings.Contains(logs.String(), "REVOKED tool=npm run="+runTok+" host=- detail=launcher_gone killed=2") {
		t.Errorf("no REVOKED line with killed=2:\n%s", logs.String())
	}
}
