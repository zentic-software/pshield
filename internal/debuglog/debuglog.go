// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package debuglog provides a log ingestion socket for streaming real-time
// debug and D-Bus log messages from pshield wrapper processes to pshield-service.
//
// pshield-service listens on log.sock and writes received lines to its logger
// (which goes to the systemd journal). pshield wrapper processes connect to
// log.sock and send structured log lines for libc call traces from
// libpshield-trace.so (in debug mode) and blocked D-Bus requests.
package debuglog

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SocketPath returns the path to the log ingestion socket.
func SocketPath(runtimeDir string) string {
	return filepath.Join(runtimeDir, "pshield", "log.sock")
}

// Serve accepts connections on ln and logs each received line via logger.
// Blocks until ln is closed.
func Serve(ln net.Listener, logger *log.Logger) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, logger)
	}
}

func handleConn(conn net.Conn, logger *log.Logger) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	// Allow long trace lines (an exec's argv).
	scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for scanner.Scan() {
		logger.Println(scanner.Text())
	}
}

// Client writes structured log messages to the pshield-service log socket.
// Safe for concurrent use by multiple goroutines.
type Client struct {
	conn  net.Conn
	mu    sync.Mutex
	runID string // the run's public ID (sandbox.LogRunID), never its token
}

// Dial connects to the log socket in runtimeDir. runID (sandbox.LogRunID) is
// included in all log messages for filtering.
// Returns (nil, nil) if the socket does not exist or the connection fails,
// allowing callers to treat logging as best-effort.
func Dial(runtimeDir, runID string) (*Client, error) {
	sockPath := SocketPath(runtimeDir)
	if _, err := os.Stat(sockPath); err != nil {
		return nil, nil
	}
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		return nil, nil // best-effort; a stale socket (service stopped) must not stop a run
	}
	return &Client{conn: conn, runID: runID}, nil
}

// Log sends a single formatted log line. The message should not contain newlines.
func (c *Client) Log(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintln(c.conn, msg)
}

// Logf formats and sends a log line.
func (c *Client) Logf(format string, args ...any) {
	c.Log(fmt.Sprintf(format, args...))
}

// Start logs that a sandboxed tool invocation has begun.
func (c *Client) Start(tool, profile string) {
	c.Logf("START tool=%s run=%s profile=%s ts=%s", tool, c.runID, profile, time.Now().UTC().Format(time.RFC3339))
}

// Stop logs that a sandboxed tool invocation has ended.
func (c *Client) Stop(tool string, exitCode int) {
	c.Logf("STOP tool=%s run=%s exit=%d ts=%s", tool, c.runID, exitCode, time.Now().UTC().Format(time.RFC3339))
}

// DebugTrace sends one line from libpshield-trace.so in the standard pshield
// log format.
func (c *Client) DebugTrace(tool, line string) {
	c.Logf("DEBUG tool=%s run=%s msg=%s ts=%s", tool, c.runID, line, time.Now().UTC().Format(time.RFC3339))
}

// DBusLog sends one D-Bus message (or proxy diagnostic) logged by
// xdg-dbus-proxy, with its verdict (dbus.Verdict*). verdict= comes before msg=
// so a grep for "verdict=denied" cannot match message text.
func (c *Client) DBusLog(tool, bus, verdict, msg string) {
	c.Logf("DBUS_LOG tool=%s run=%s bus=%s verdict=%s msg=%s ts=%s", tool, c.runID, bus, verdict, msg, time.Now().UTC().Format(time.RFC3339))
}

// HookRun logs one workspace hook that ran on the host: its phase (pre or
// post), the commands[] pattern that selected it, how it ended ("exit=0", or
// "exit=1 detail=timeout"), how long it took, and its argv.
func (c *Client) HookRun(tool, phase, rule, outcome string, d time.Duration, argv []string) {
	c.Logf("HOOK tool=%s run=%s phase=%s rule=%q %s duration=%s argv=%q ts=%s", tool, c.runID, phase, rule, outcome, d.Round(time.Millisecond), strings.Join(argv, " "), time.Now().UTC().Format(time.RFC3339))
}

// HookRefused logs that a rule's hooks were not allowed to run (and so the
// command did not launch): detail is not_approved or disabled.
func (c *Client) HookRefused(tool, rule, detail, reason string) {
	c.Logf("HOOK tool=%s run=%s phase=- rule=%q detail=%s reason=%q ts=%s", tool, c.runID, rule, detail, reason, time.Now().UTC().Format(time.RFC3339))
}

// maxActionArgvLog bounds the argv in an ACTION record: an action's arguments
// come from the sandbox and can be megabytes long.
const maxActionArgvLog = 4 << 10

// ActionRun logs one action that ran on the host: its name, how it ended
// ("exit=0", or "exit=137 detail=disconnected"), how long it took, and its
// argv (cut at maxActionArgvLog).
func (c *Client) ActionRun(tool, action, outcome string, d time.Duration, argv []string) {
	shown := strings.Join(argv, " ")
	if len(shown) > maxActionArgvLog {
		shown = shown[:maxActionArgvLog] + "..."
	}
	c.Logf("ACTION tool=%s run=%s action=%s %s duration=%s argv=%q ts=%s", tool, c.runID, action, outcome, d.Round(time.Millisecond), shown, time.Now().UTC().Format(time.RFC3339))
}

// ActionRefused logs that a granted action was not allowed to run (and so the
// command did not launch): detail is not_approved, disabled, or
// no_forward_line.
func (c *Client) ActionRefused(tool, action, detail, reason string) {
	c.Logf("ACTION tool=%s run=%s action=%s detail=%s reason=%q ts=%s", tool, c.runID, action, detail, reason, time.Now().UTC().Format(time.RFC3339))
}

// Close closes the underlying connection.
func (c *Client) Close() error {
	return c.conn.Close()
}
