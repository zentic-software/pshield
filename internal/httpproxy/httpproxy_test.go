// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package httpproxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// fakeProxy starts a TCP listener that speaks just enough of the HTTP CONNECT
// protocol for the client under test. It reads the CONNECT request line, sends
// the supplied status, and then (on 200) echoes any tunnelled bytes back.
func fakeProxy(t *testing.T, status string, echo bool) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		// Consume the CONNECT request (request line + headers up to blank line).
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method != http.MethodConnect {
			io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
			return
		}
		io.WriteString(conn, status)
		if echo {
			io.Copy(conn, br) // echo tunnelled bytes back
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestDial_Success(t *testing.T) {
	ln := fakeProxy(t, "HTTP/1.1 200 Connection Established\r\n\r\n", true)

	conn, err := Dial(ln.Addr().String(), "example.com:443")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	// The tunnel should now be transparent — bytes we write come back via echo.
	const payload = "hello tunnel"
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != payload {
		t.Errorf("tunnel echo = %q, want %q", buf, payload)
	}
}

func TestDial_ProxyRejects(t *testing.T) {
	ln := fakeProxy(t, "HTTP/1.1 403 Forbidden\r\n\r\n", false)

	conn, err := Dial(ln.Addr().String(), "blocked.example.com:443")
	if err == nil {
		conn.Close()
		t.Fatal("expected error on non-200 CONNECT response")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("error %q should mention the rejecting status", err)
	}
}

func TestDial_BadTarget(t *testing.T) {
	if _, err := Dial("127.0.0.1:1", "no-port-here"); err == nil {
		t.Fatal("expected error for target without host:port")
	}
}

func TestDial_ProxyUnreachable(t *testing.T) {
	// 127.0.0.1:1 is reserved/unused — dial should fail fast.
	if _, err := Dial("127.0.0.1:1", "example.com:443"); err == nil {
		t.Fatal("expected error dialling an unreachable proxy")
	}
}

// Half-closing the tunnel must reach the far side as EOF while the reply is
// still readable; pshield-service's tunnel relies on this for HTTP upstreams.
func TestDial_CloseWriteKeepsReply(t *testing.T) {
	ln := fakeProxy(t, "HTTP/1.1 200 Connection Established\r\n\r\n", true)
	conn, err := Dial(ln.Addr().String(), "example.com:443")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("tunnel conn does not support CloseWrite")
	}
	io.WriteString(conn, "request") //nolint:errcheck
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The echo server sees EOF after "request", echoes it, and closes.
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "request" {
		t.Errorf("reply = %q, %v", got, err)
	}
}
