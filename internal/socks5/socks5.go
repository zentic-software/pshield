// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package socks5 provides a minimal SOCKS5 client and server side with
// no-auth support. It speaks enough of RFC 1928 to establish a CONNECT tunnel:
// the client is how pshield-service reaches an upstream SOCKS5 proxy, the
// server side (server.go) is how pshield-bridge serves ALL_PROXY clients.
package socks5

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// Dial connects to targetAddr ("host:port") by tunnelling through the SOCKS5
// proxy at proxyAddr. Only the no-authentication method is supported.
func Dial(proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid target address %q: %w", targetAddr, err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid port %q: %w", portStr, err)
	}
	// The CONNECT request carries the name's length in one byte. A longer
	// name would wrap, and the proxy would read a different host and port.
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("socks5: hostname of %d bytes cannot be sent (1-255)", len(host))
	}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy %q: %w", proxyAddr, err)
	}

	if err := handshake(conn, host, uint16(port)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func handshake(conn net.Conn, host string, port uint16) error {
	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("socks5: write greeting: %w", err)
	}

	// Server choice: VER=5, METHOD=0
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("socks5: read method selection: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("socks5: unexpected version byte %#x", resp[0])
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5: proxy requires authentication (method %#x)", resp[1])
	}

	// CONNECT request: VER=5, CMD=CONNECT, RSV=0, ATYP=DOMAINNAME
	req := []byte{0x05, 0x01, 0x00, 0x03}
	req = append(req, byte(len(host)))
	req = append(req, []byte(host)...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, port)
	req = append(req, portBytes...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write CONNECT request: %w", err)
	}

	// Response: VER, REP, RSV, ATYP
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return fmt.Errorf("socks5: read response header: %w", err)
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5: CONNECT failed, reply code %#x", hdr[1])
	}

	// Consume the bound address (we do not use it)
	if err := skipBoundAddr(conn, hdr[3]); err != nil {
		return err
	}
	return nil
}

func skipBoundAddr(r io.Reader, atyp byte) error {
	switch atyp {
	case 0x01: // IPv4 (4 bytes) + port (2 bytes)
		_, err := io.ReadFull(r, make([]byte, 6))
		return err
	case 0x03: // domain name: 1-byte length + name + port (2 bytes)
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return fmt.Errorf("socks5: read domain length: %w", err)
		}
		_, err := io.ReadFull(r, make([]byte, int(lenBuf[0])+2))
		return err
	case 0x04: // IPv6 (16 bytes) + port (2 bytes)
		_, err := io.ReadFull(r, make([]byte, 18))
		return err
	default:
		return fmt.Errorf("socks5: unknown address type %#x", atyp)
	}
}
