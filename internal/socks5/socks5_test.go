// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package socks5

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// mockSOCKS5Server is a minimal SOCKS5 server for testing.
func mockSOCKS5Server(t *testing.T, handle func(conn net.Conn, host string, port uint16)) net.Listener {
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
		serveSOCKS5(t, conn, handle)
	}()
	return ln
}

func serveSOCKS5(t *testing.T, conn net.Conn, handle func(net.Conn, string, uint16)) {
	t.Helper()
	// Read greeting
	hdr := make([]byte, 2)
	io.ReadFull(conn, hdr)
	methods := make([]byte, hdr[1])
	io.ReadFull(conn, methods)

	// Reply: no auth
	conn.Write([]byte{0x05, 0x00})

	// Read CONNECT request
	req := make([]byte, 4)
	io.ReadFull(conn, req)

	var host string
	var port uint16

	switch req[3] {
	case 0x03: // domain
		lenBuf := make([]byte, 1)
		io.ReadFull(conn, lenBuf)
		domBuf := make([]byte, lenBuf[0])
		io.ReadFull(conn, domBuf)
		host = string(domBuf)
		portBuf := make([]byte, 2)
		io.ReadFull(conn, portBuf)
		port = binary.BigEndian.Uint16(portBuf)
	case 0x01: // IPv4
		addrBuf := make([]byte, 6)
		io.ReadFull(conn, addrBuf)
		host = net.IP(addrBuf[:4]).String()
		port = binary.BigEndian.Uint16(addrBuf[4:])
	}

	// Reply: success
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	handle(conn, host, port)
}

func TestDial_Success(t *testing.T) {
	ln := mockSOCKS5Server(t, func(conn net.Conn, host string, port uint16) {
		if host != "example.com" || port != 443 {
			t.Errorf("unexpected target %s:%d", host, port)
		}
		conn.Write([]byte("tunneled"))
	})
	defer ln.Close()

	conn, err := Dial(ln.Addr().String(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	buf := make([]byte, 8)
	io.ReadFull(conn, buf)
	if string(buf) != "tunneled" {
		t.Errorf("unexpected data: %q", buf)
	}
}

func TestDial_InvalidTargetAddress(t *testing.T) {
	_, err := Dial("127.0.0.1:9999", "nocolon")
	if err == nil {
		t.Error("expected error for address without port")
	}
}

func TestDial_ProxyRefused(t *testing.T) {
	_, err := Dial("127.0.0.1:1", "example.com:443")
	if err == nil {
		t.Error("expected error when proxy is not listening")
	}
}

func TestDial_AuthRequired(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Read greeting
		hdr := make([]byte, 2)
		io.ReadFull(conn, hdr)
		io.ReadFull(conn, make([]byte, hdr[1]))
		// Reply: requires auth (method 0x02 = username/password)
		conn.Write([]byte{0x05, 0x02})
	}()

	_, err = Dial(ln.Addr().String(), "example.com:443")
	if err == nil {
		t.Error("expected error when proxy requires authentication")
	}
	if !strings.Contains(err.Error(), "authentication") {
		t.Errorf("unexpected error: %v", err)
	}
}

// A hostname the one-byte length cannot carry is refused before the proxy is
// dialled: 256 bytes would arrive as a 0-byte name followed by the rest.
func TestSec_DialRefusesUnencodableHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	host := "evil.comXY" + strings.Repeat("a", 246) + ".npmjs.org"
	if _, err := Dial(ln.Addr().String(), net.JoinHostPort(host, "443")); err == nil || !strings.Contains(err.Error(), "cannot be sent") {
		t.Fatalf("Dial with a %d-byte host: err = %v, want a refusal", len(host), err)
	}
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)) //nolint:errcheck
	if c, err := ln.Accept(); err == nil {
		c.Close()
		t.Error("Dial connected to the proxy before refusing the host")
	}
}
