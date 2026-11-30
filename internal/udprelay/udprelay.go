// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package udprelay defines the protocol on udp.sock, the SOCK_SEQPACKET unix
// socket that carries SOCKS5 UDP associations from pshield-bridge (inside the
// sandbox) to pshield-service (on the host). Unix sockets cross the network
// namespace boundary because they are filesystem objects; SEQPACKET keeps
// datagram boundaries, so each message is exactly one datagram.
//
// One connection is one association:
//
//  1. bridge → service: the hello, "tool\ntoken".
//  2. service → bridge: "OK", or "ERR <detail>" and the service closes.
//  3. Then every message either way is one SOCKS5 UDP datagram
//     (RSV RSV FRAG ATYP ADDR PORT DATA, see socks5.ParseUDPDatagram): from
//     the bridge the address is the destination, from the service it is the
//     source of a reply. The bridge forwards datagrams verbatim; the service
//     parses and checks every one.
//
// The association ends when either side closes the connection (the bridge
// does when the client's SOCKS5 TCP control connection closes).
package udprelay

import (
	"fmt"
	"strings"
)

// SocketName is the file name of the relay socket, next to proxy.sock on the
// host and at /run/pshield/udp.sock inside the sandbox.
const SocketName = "udp.sock"

// MaxMessage bounds one message: a 65535-byte UDP payload plus the largest
// SOCKS5 UDP header (3 + 1 + 1 + 255 + 2 bytes).
const MaxMessage = 65535 + 262

// OK is the service's acceptance of a hello.
const OK = "OK"

// Hello encodes the first message of an association.
func Hello(tool, token string) []byte {
	return []byte(tool + "\n" + token)
}

// ParseHello decodes a hello.
func ParseHello(b []byte) (tool, token string, err error) {
	tool, token, ok := strings.Cut(string(b), "\n")
	if !ok || tool == "" || token == "" || strings.Contains(token, "\n") {
		return "", "", fmt.Errorf("udprelay: malformed hello")
	}
	return tool, token, nil
}

// Refusal encodes the service's refusal of a hello.
func Refusal(detail string) []byte { return []byte("ERR " + detail) }
