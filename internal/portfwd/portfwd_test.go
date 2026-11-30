// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package portfwd

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
)

func TestWriteReadPortHeader_RoundTrip(t *testing.T) {
	for _, port := range []int{1024, 3000, 8080, 65535} {
		var buf bytes.Buffer
		if err := WritePortHeader(&buf, port); err != nil {
			t.Fatalf("WritePortHeader(%d): %v", port, err)
		}
		got, err := ReadPortHeader(&buf)
		if err != nil {
			t.Fatalf("ReadPortHeader (port %d): %v", port, err)
		}
		if got != port {
			t.Errorf("ReadPortHeader = %d, want %d", got, port)
		}
	}
}

func TestWritePortHeader_Format(t *testing.T) {
	var buf bytes.Buffer
	WritePortHeader(&buf, 3000) //nolint:errcheck
	if got := buf.String(); got != "PORT 3000\n" {
		t.Errorf("WritePortHeader(3000) = %q, want %q", got, "PORT 3000\n")
	}
}

func TestReadPortHeader_InvalidFormat(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"empty", "\n"},
		{"no prefix", "3000\n"},
		{"wrong prefix", "FWD 3000\n"},
		{"missing port", "PORT \n"},
		{"not a number", "PORT abc\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadPortHeader(strings.NewReader(tt.input))
			if err == nil {
				t.Error("expected error for invalid format")
			}
		})
	}
}

func TestReadPortHeader_OutOfRange(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"zero", "PORT 0\n"},
		{"negative", "PORT -1\n"},
		{"too large", "PORT 70000\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReadPortHeader(strings.NewReader(tt.input))
			if err == nil {
				t.Error("expected error for out-of-range port")
			}
		})
	}
}

func TestReadPortHeader_NoNewline(t *testing.T) {
	_, err := ReadPortHeader(strings.NewReader("PORT 3000"))
	// The reader hits EOF before a newline, so the byte-by-byte read fails.
	if err == nil {
		t.Error("expected error when newline is missing")
	}
}

func TestRelay_BidirectionalTransfer(t *testing.T) {
	// Create two pipe pairs: clientA-serverA and clientB-serverB.
	// Relay connects serverA <-> serverB.
	// We write on clientA, read from clientB and vice versa.
	clientA, serverA := net.Pipe()
	clientB, serverB := net.Pipe()

	go Relay(serverA, serverB)

	// Write from A side, read from B side.
	msg1 := "hello from A"
	go func() {
		io.WriteString(clientA, msg1) //nolint:errcheck
		clientA.Close()
	}()

	buf := make([]byte, 256)
	n, _ := io.ReadFull(clientB, buf[:len(msg1)])
	if string(buf[:n]) != msg1 {
		t.Errorf("B received %q, want %q", buf[:n], msg1)
	}

	// After A closes, B's read side should eventually get EOF.
	clientB.Close()
}

func TestRelay_ReverseDirection(t *testing.T) {
	clientA, serverA := net.Pipe()
	clientB, serverB := net.Pipe()

	go Relay(serverA, serverB)

	// Write from B side, read from A side.
	msg := "hello from B"
	go func() {
		io.WriteString(clientB, msg) //nolint:errcheck
		clientB.Close()
	}()

	buf := make([]byte, 256)
	n, _ := io.ReadFull(clientA, buf[:len(msg)])
	if string(buf[:n]) != msg {
		t.Errorf("A received %q, want %q", buf[:n], msg)
	}

	clientA.Close()
}

// The sender writes the header and then relays the client's first bytes
// straight away, so both often arrive in one read. ReadPortHeader must leave
// everything after the newline in the connection for Relay.
func TestReadPortHeader_LeavesPayloadUnread(t *testing.T) {
	const payload = "GET /docs/ HTTP/1.1\r\nHost: localhost:4000\r\n\r\n"
	r := strings.NewReader("PORT 4000\n" + payload)

	port, err := ReadPortHeader(r)
	if err != nil {
		t.Fatalf("ReadPortHeader: %v", err)
	}
	if port != 4000 {
		t.Errorf("port = %d, want 4000", port)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != payload {
		t.Errorf("bytes after header = %q, want %q", rest, payload)
	}
}

func TestReadPortHeader_TooLong(t *testing.T) {
	_, err := ReadPortHeader(strings.NewReader(strings.Repeat("A", 64) + "\n"))
	if err == nil {
		t.Error("expected error for a header line with no newline within the limit")
	}
}
