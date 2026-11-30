// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/sandbox"
)

func TestForwardWarnings(t *testing.T) {
	now := time.Now()
	runs := []sandbox.SandboxToHostRun{
		{Token: "old", Ports: []int{8250, 3000}, Registered: now.Add(-2 * time.Second)},
		{Token: "self", Ports: []int{8250, 3000, 4000, 5000}, Registered: now.Add(-time.Second)},
		{Token: "young", Ports: []int{4000}, Registered: now},
	}
	busy := map[int]bool{5000: true, 4000: false}

	got := forwardWarnings("self", []int{8250, 3000, 4000, 5000}, busy, runs)
	if len(got) != 3 {
		t.Fatalf("got %d warnings, want 3 (8250, 3000 older run; 5000 busy): %q", len(got), got)
	}
	oldID := sandbox.LogRunID("old")
	for i, port := range []string{"8250", "3000"} {
		if !strings.Contains(got[i], "port "+port+" ") || !strings.Contains(got[i], "run="+oldID) {
			t.Errorf("warning %d = %q, want port %s and run=%s", i, got[i], port, oldID)
		}
	}
	if !strings.Contains(got[2], "port 5000 ") || !strings.Contains(got[2], "another process") {
		t.Errorf("warning 2 = %q, want port 5000 held by another process", got[2])
	}
	for _, w := range got {
		for _, tok := range []string{"old", "self", "young"} {
			if strings.Contains(w, "="+tok) {
				t.Errorf("warning %q contains a token", w)
			}
		}
	}
}

func TestForwardWarnings_SelfMissing(t *testing.T) {
	// If this run's own file is not in the list, no run counts as older.
	runs := []sandbox.SandboxToHostRun{{Token: "other", Ports: []int{8250}}}
	if got := forwardWarnings("self", []int{8250}, nil, runs); len(got) != 0 {
		t.Errorf("got %q, want no warnings", got)
	}
}

func TestBusyLoopbackPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	held := ln.Addr().(*net.TCPAddr).Port

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := free.Addr().(*net.TCPAddr).Port
	free.Close()

	tokenDir := t.TempDir()
	busy := busyLoopbackPorts(tokenDir, []int{held, freePort})
	if !busy[held] || busy[freePort] {
		t.Errorf("busy = %v, want only %d", busy, held)
	}

	// A port another run registered is not dialled: its connection would
	// reach that run's sandbox.
	claimed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer claimed.Close()
	claimedPort := claimed.Addr().(*net.TCPAddr).Port
	if err := sandbox.WriteSandboxToHost(tokenDir, "other", "/s.sock", []int{claimedPort}); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 1)
	go func() {
		if c, err := claimed.Accept(); err == nil {
			c.Close()
			accepted <- struct{}{}
		}
	}()
	if busy := busyLoopbackPorts(tokenDir, []int{claimedPort}); busy[claimedPort] {
		t.Errorf("busy = %v, want a claimed port left undialled", busy)
	}
	select {
	case <-accepted:
		t.Error("probe dialled a port another run registered")
	case <-time.After(200 * time.Millisecond):
	}
}
