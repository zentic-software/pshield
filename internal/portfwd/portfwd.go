// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package portfwd carries the small wire protocol shared by both
// localhost forwarders (forward_sandbox_to_host and forward_host_to_sandbox)
// between pshield-bridge (inside sandbox) and pshield-service (on host).
//
// The protocol is minimal: whichever side initiates the unix-socket
// connection writes "PORT <n>\n" first; the receiver reads it, dials
// 127.0.0.1:<n> on its own side, and Relay copies bytes bidirectionally.
package portfwd

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// WritePortHeader writes the loopback-bridge header "PORT <n>\n" to w.
func WritePortHeader(w io.Writer, port int) error {
	_, err := fmt.Fprintf(w, "PORT %d\n", port)
	return err
}

// maxPortHeaderLen bounds the header line, newline included. "PORT 65535\n"
// is 11 bytes; the slack leaves room for nothing a valid header needs.
const maxPortHeaderLen = 16

// ReadPortHeader reads and parses a "PORT <n>\n" header from r.
// Returns the port number or an error if the format is invalid
// or the port is out of range.
//
// It reads one byte at a time and stops at the newline, so every byte after
// the header is left in r for Relay. A buffered reader would swallow them:
// the sender writes the header and then immediately relays the client's
// first bytes (e.g. a browser's HTTP request), and when both land in the same
// read the request was silently dropped and the connection hung.
func ReadPortHeader(r io.Reader) (int, error) {
	var buf [maxPortHeaderLen]byte
	n := 0
	for {
		if n == len(buf) {
			return 0, fmt.Errorf("invalid port header: %q: no newline in %d bytes", buf[:n], len(buf))
		}
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			return 0, fmt.Errorf("read port header: %w", err)
		}
		n++
		if buf[n-1] == '\n' {
			break
		}
	}
	line := string(buf[:n-1])
	if !strings.HasPrefix(line, "PORT ") {
		return 0, fmt.Errorf("invalid port header: %q", line)
	}
	portStr := line[len("PORT "):]
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid port number %q: %w", portStr, err)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %d out of range (1-65535)", port)
	}
	return port, nil
}

// Relay copies data bidirectionally between a and b until both directions
// end. Each side's EOF is passed on as a half-close; the caller closes both
// connections.
func Relay(a, b net.Conn) {
	done := make(chan struct{}, 2)

	go func() {
		io.Copy(b, a) //nolint:errcheck
		closeWrite(b)
		done <- struct{}{}
	}()

	go func() {
		io.Copy(a, b) //nolint:errcheck
		closeWrite(a)
		done <- struct{}{}
	}()

	<-done
	<-done
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if tc, ok := c.(halfCloser); ok {
		tc.CloseWrite() //nolint:errcheck
	} else {
		c.Close() //nolint:errcheck
	}
}
