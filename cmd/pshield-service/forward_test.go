// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/portfwd"
	"github.com/zentic-software/pshield/internal/sandbox"
)

func TestSandboxToHostManager_StartsAndStopsListeners(t *testing.T) {
	tokenDir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	mgr := newSandboxToHostManager(tokenDir, logger)

	// Stand up a unix socket that the manager will dial; this stands in for
	// the in-sandbox pshield-bridge listening on sandbox_to_host.sock.
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "sandbox_to_host.sock")
	bridgeLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer bridgeLn.Close()

	// Read the PORT header on each connection and echo a confirmation.
	go func() {
		for {
			conn, err := bridgeLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				port, err := portfwd.ReadPortHeader(c)
				if err != nil {
					return
				}
				fmt.Fprintf(c, "connected to port %d", port)
			}(conn)
		}
	}()

	// Drop a registration file to trigger the manager.
	token := "test-token-abc"
	port := findFreePort(t)
	if err := sandbox.WriteSandboxToHost(tokenDir, token, sockPath, []int{port}); err != nil {
		t.Fatal(err)
	}

	mgr.scan()

	mgr.mu.Lock()
	entry, ok := mgr.active[token]
	mgr.mu.Unlock()
	if !ok {
		t.Fatal("expected active entry for token")
	}
	if len(entry.listeners) != 1 {
		t.Fatalf("expected 1 sandbox-to-host listener, got %d", len(entry.listeners))
	}

	// Dial the host-side listener as if we were a browser.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 127.0.0.1:%d: %v", port, err)
	}
	defer conn.Close()

	buf := make([]byte, 256)
	n, _ := io.ReadAtLeast(conn, buf, 1)
	got := string(buf[:n])
	want := fmt.Sprintf("connected to port %d", port)
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	conn.Close()

	// Remove the registration file — listener should stop on next scan.
	sandbox.RemoveSandboxToHost(tokenDir, token)
	mgr.scan()

	mgr.mu.Lock()
	_, stillActive := mgr.active[token]
	mgr.mu.Unlock()
	if stillActive {
		t.Error("expected token to be removed from active map")
	}

	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond); err == nil {
		t.Error("expected dial to fail after sandbox-to-host listener stopped")
	}
}

func TestSandboxToHostManager_PortConflict_SkipsPort(t *testing.T) {
	tokenDir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	mgr := newSandboxToHostManager(tokenDir, logger)

	// Occupy the port we'll try to listen on.
	port := findFreePort(t)
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()

	// Registration points at a non-functional socket — we only care that
	// scan() handles the listen conflict without crashing.
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "sandbox_to_host.sock")
	os.Create(sockPath) //nolint:errcheck

	token := "conflict-token"
	if err := sandbox.WriteSandboxToHost(tokenDir, token, sockPath, []int{port}); err != nil {
		t.Fatal(err)
	}

	mgr.scan()

	mgr.mu.Lock()
	entry := mgr.active[token]
	mgr.mu.Unlock()

	if entry == nil {
		t.Fatal("expected entry to exist")
	}
	if len(entry.listeners) != 0 {
		t.Errorf("expected 0 listeners (port conflict), got %d", len(entry.listeners))
	}
}

// registerAt writes a sandbox_to_host registration with the given mtime, so
// tests control which run is older.
func registerAt(t *testing.T, tokenDir, token string, ports []int, at time.Time) {
	t.Helper()
	if err := sandbox.WriteSandboxToHost(tokenDir, token, filepath.Join(t.TempDir(), "s.sock"), ports); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(tokenDir, token+sandbox.SandboxToHostExt), at, at); err != nil {
		t.Fatal(err)
	}
}

func listening(mgr *sandboxToHostManager, token string, port int) bool {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	e := mgr.active[token]
	if e == nil {
		return false
	}
	_, ok := e.listeners[port]
	return ok
}

func TestSandboxToHostManager_SharedPort_OlderRunOnly(t *testing.T) {
	tokenDir := t.TempDir()
	mgr := newSandboxToHostManager(tokenDir, log.New(io.Discard, "", 0))
	defer mgr.stopAll()

	port := findFreePort(t)
	now := time.Now()
	// "a-young" sorts first by name, so only the mtime can make "z-old" win.
	registerAt(t, tokenDir, "a-young", []int{port}, now)
	registerAt(t, tokenDir, "z-old", []int{port}, now.Add(-time.Second))

	mgr.scan()
	if !listening(mgr, "z-old", port) {
		t.Fatal("older run should hold the port")
	}
	if listening(mgr, "a-young", port) {
		t.Fatal("younger run should not hold the port")
	}

	// No handover: the younger run must not take the port when the older
	// one ends (or restarts), or it would take over that run's host port.
	sandbox.RemoveSandboxToHost(tokenDir, "z-old")
	mgr.scan()
	mgr.scan()
	if listening(mgr, "a-young", port) {
		t.Fatal("younger run must not get the port when the older run ends")
	}
}

func TestSandboxToHostManager_UnreadableFile_KeepsRun(t *testing.T) {
	tokenDir := t.TempDir()
	mgr := newSandboxToHostManager(tokenDir, log.New(io.Discard, "", 0))
	defer mgr.stopAll()

	port := findFreePort(t)
	now := time.Now()
	registerAt(t, tokenDir, "old", []int{port}, now.Add(-time.Second))
	registerAt(t, tokenDir, "young", []int{port}, now)
	mgr.scan()

	// A read that fails for one scan (EMFILE in real life) must not end
	// the run: its listener would close, and the younger run could bind.
	path := filepath.Join(tokenDir, "old"+sandbox.SandboxToHostExt)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("file still readable after chmod 0 (running as root?)")
	}
	mgr.scan()
	if !listening(mgr, "old", port) || listening(mgr, "young", port) {
		t.Fatal("an unreadable registration must keep its run's listeners")
	}
	os.Chmod(path, 0o600) //nolint:errcheck
	mgr.scan()
	if !listening(mgr, "old", port) {
		t.Fatal("old run lost its port after the file became readable again")
	}
}

func TestSandboxToHostManager_OutsideHolder_NotRetried(t *testing.T) {
	tokenDir := t.TempDir()
	mgr := newSandboxToHostManager(tokenDir, log.New(io.Discard, "", 0))
	defer mgr.stopAll()

	port := findFreePort(t)
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	registerAt(t, tokenDir, "tok", []int{port}, time.Now())
	mgr.scan()

	// The host service restarts: its port must not pass to the sandbox.
	blocker.Close()
	mgr.scan()
	mgr.scan()
	if listening(mgr, "tok", port) {
		t.Fatal("a port held by a non-pshield process must not be taken once it frees")
	}
}

func TestSandboxToHostManager_StopAll(t *testing.T) {
	tokenDir := t.TempDir()
	logger := log.New(io.Discard, "", 0)

	mgr := newSandboxToHostManager(tokenDir, logger)

	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "sandbox_to_host.sock")
	os.Create(sockPath) //nolint:errcheck

	port := findFreePort(t)
	token := "stop-all-token"
	if err := sandbox.WriteSandboxToHost(tokenDir, token, sockPath, []int{port}); err != nil {
		t.Fatal(err)
	}

	mgr.scan()

	mgr.mu.Lock()
	count := len(mgr.active)
	mgr.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected 1 active, got %d", count)
	}

	mgr.stopAll()

	mgr.mu.Lock()
	count = len(mgr.active)
	mgr.mu.Unlock()
	if count != 0 {
		t.Errorf("expected 0 active after stopAll, got %d", count)
	}
}

// findFreePort returns a random available TCP port.
func findFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}
