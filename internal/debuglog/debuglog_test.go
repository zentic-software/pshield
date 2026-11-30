// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package debuglog

import (
	"bufio"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSocketPath(t *testing.T) {
	got := SocketPath("/run/user/1000")
	want := "/run/user/1000/pshield/log.sock"
	if got != want {
		t.Errorf("SocketPath = %q, want %q", got, want)
	}
}

func TestServeAndClient(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "log.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Collect logged messages with mutex protection.
	var mu sync.Mutex
	var logged []string
	logBuf := log.New(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		logged = append(logged, strings.TrimSpace(string(p)))
		return len(p), nil
	}), "", 0)

	go Serve(ln, logBuf)

	// Connect a client.
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	client := &Client{conn: conn, runID: "abc12345"}

	client.Log("hello world")
	client.DebugTrace("npm", "getenv(\"HOME\") = \"/home/user\"")
	client.DBusLog("npm", "session", "hidden", "C2: -> org.freedesktop.Notifications call org.freedesktop.Notifications.Notify at /org/freedesktop/Notifications")
	client.Close()

	// Give the server goroutine time to process.
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()

	if len(logged) < 3 {
		t.Fatalf("expected at least 3 logged messages, got %d: %v", len(logged), logged)
	}

	if !strings.Contains(logged[0], "hello world") {
		t.Errorf("logged[0] = %q, want to contain 'hello world'", logged[0])
	}
	if !strings.Contains(logged[1], "DEBUG tool=npm run=abc12345") {
		t.Errorf("logged[1] = %q, want to contain 'DEBUG tool=npm run=abc12345'", logged[1])
	}
	if want := "DBUS_LOG tool=npm run=abc12345 bus=session verdict=hidden msg=C2: -> org.freedesktop.Notifications call"; !strings.Contains(logged[2], want) {
		t.Errorf("logged[2] = %q, want to contain %q", logged[2], want)
	}
}

func TestDialNonexistentSocket(t *testing.T) {
	client, err := Dial("/nonexistent/runtime/dir", "testtoken")
	if client != nil {
		t.Error("expected nil client for nonexistent socket")
		client.Close()
	}
	if err != nil {
		t.Errorf("expected nil error for nonexistent socket, got %v", err)
	}
}

func TestDialExistingSocket(t *testing.T) {
	tmpDir := t.TempDir()

	// Create the pshield subdirectory and socket.
	pshieldDir := filepath.Join(tmpDir, "pshield")
	if err := os.MkdirAll(pshieldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(pshieldDir, "log.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Serve to accept the connection.
	go Serve(ln, log.New(os.Stderr, "", 0))

	client, err := Dial(tmpDir, "abcdef1234567890")
	if err != nil {
		t.Fatalf("Dial returned error: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil client")
	}
	if client.runID != "abcdef1234567890" {
		t.Errorf("runID = %q, want %q", client.runID, "abcdef1234567890")
	}
	client.Close()
}

func TestClientConcurrentWrites(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "log.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Accept one connection, count lines.
	lineCount := make(chan int, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			lineCount <- 0
			return
		}
		defer conn.Close()
		n := 0
		scanner := bufio.NewScanner(conn)
		for scanner.Scan() {
			n++
		}
		lineCount <- n
	}()

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{conn: conn}

	// Write from multiple goroutines.
	const writers = 10
	const linesPerWriter = 20
	done := make(chan struct{})
	for i := 0; i < writers; i++ {
		go func(id int) {
			for j := 0; j < linesPerWriter; j++ {
				client.Logf("writer=%d line=%d", id, j)
			}
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < writers; i++ {
		<-done
	}
	client.Close()

	got := <-lineCount
	want := writers * linesPerWriter
	if got != want {
		t.Errorf("received %d lines, want %d", got, want)
	}
}

// writerFunc adapts a function into an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
