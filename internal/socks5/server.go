// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package socks5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

// Version is the first byte of every SOCKS5 greeting. pshield-bridge peeks at
// it to tell a SOCKS5 client from an HTTP one on the same port.
const Version = 0x05

// Reply codes (RFC 1928 §6) sent by the server side.
const (
	ReplySucceeded           byte = 0x00
	ReplyGeneralFailure      byte = 0x01
	ReplyNotAllowed          byte = 0x02 // connection not allowed by ruleset
	ReplyHostUnreachable     byte = 0x04
	ReplyCommandNotSupported byte = 0x07
	ReplyAddressNotSupported byte = 0x08
)

// ErrHandled reports that ReadRequest already sent the client a final
// failure reply (no acceptable method, unsupported command or address type,
// invalid hostname); the caller only has to close the connection.
var ErrHandled = errors.New("socks5: request refused")

// SOCKS5 commands accepted by ReadRequest.
const (
	CmdConnect      byte = 0x01
	CmdUDPAssociate byte = 0x03
)

// Request is a parsed SOCKS5 request.
type Request struct {
	Cmd byte // CmdConnect or CmdUDPAssociate
	// Target is "host:port" (IPv6 bracketed). For CONNECT it is the
	// destination; for UDP ASSOCIATE it is the address the client says it
	// will send datagrams from (often 0.0.0.0:0, "not known yet").
	Target string
}

// ReadRequest performs the server side of a SOCKS5 handshake: it accepts only
// the no-authentication method and the CONNECT and UDP ASSOCIATE commands.
// BIND is refused (reply 0x07) because it would open an inbound path that
// pshield does not mediate. The caller must answer a successful return with
// WriteReply or WriteReplyAddr.
//
// Domain names are passed through unresolved (socks5h semantics), so policy
// matches the hostname exactly as it does for HTTP CONNECT. They are restricted
// to printable ASCII without spaces or ':', because the target ends up in an
// HTTP request line.
func ReadRequest(r io.Reader, w io.Writer) (Request, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return Request{}, fmt.Errorf("socks5: read greeting: %w", err)
	}
	if hdr[0] != Version {
		return Request{}, fmt.Errorf("socks5: unsupported version %#x", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return Request{}, fmt.Errorf("socks5: read methods: %w", err)
	}
	noAuth := false
	for _, m := range methods {
		if m == 0x00 {
			noAuth = true
		}
	}
	if !noAuth {
		w.Write([]byte{Version, 0xFF}) //nolint:errcheck
		return Request{}, ErrHandled
	}
	if _, err := w.Write([]byte{Version, 0x00}); err != nil {
		return Request{}, fmt.Errorf("socks5: write method selection: %w", err)
	}

	// Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil {
		return Request{}, fmt.Errorf("socks5: read request: %w", err)
	}
	if req[0] != Version {
		return Request{}, fmt.Errorf("socks5: unsupported request version %#x", req[0])
	}
	if req[1] != CmdConnect && req[1] != CmdUDPAssociate {
		WriteReply(w, ReplyCommandNotSupported) //nolint:errcheck
		return Request{}, ErrHandled
	}

	addr, err := readAddr(r, req[3])
	if errors.Is(err, errBadAddr) {
		WriteReply(w, ReplyAddressNotSupported) //nolint:errcheck
		return Request{}, ErrHandled
	}
	if err != nil {
		return Request{}, err
	}
	return Request{Cmd: req[1], Target: addr.String()}, nil
}

// Addr is a SOCKS5 address: a hostname (Domain) or an IP literal, and a port.
type Addr struct {
	Host   string
	Port   int
	Domain bool
}

// String returns "host:port" (IPv6 bracketed).
func (a Addr) String() string { return net.JoinHostPort(a.Host, strconv.Itoa(a.Port)) }

// errBadAddr marks an address the server refuses with reply 0x08.
var errBadAddr = errors.New("socks5: unsupported or invalid address")

// readAddr reads ATYP's address and the port that follows it.
func readAddr(r io.Reader, atyp byte) (Addr, error) {
	var a Addr
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return a, fmt.Errorf("socks5: read IPv4 address: %w", err)
		}
		a.Host = net.IP(ip).String()
	case 0x03: // domain name
		n := make([]byte, 1)
		if _, err := io.ReadFull(r, n); err != nil {
			return a, fmt.Errorf("socks5: read domain length: %w", err)
		}
		name := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return a, fmt.Errorf("socks5: read domain: %w", err)
		}
		if !validDomain(name) {
			return a, errBadAddr
		}
		a.Host, a.Domain = string(name), true
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return a, fmt.Errorf("socks5: read IPv6 address: %w", err)
		}
		a.Host = net.IP(ip).String()
	default:
		return a, errBadAddr
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(r, port); err != nil {
		return a, fmt.Errorf("socks5: read port: %w", err)
	}
	a.Port = int(binary.BigEndian.Uint16(port))
	return a, nil
}

// appendAddr appends ATYP, the address, and the port.
func appendAddr(dst []byte, a Addr) []byte {
	ip := net.ParseIP(a.Host)
	switch {
	case a.Domain || ip == nil:
		dst = append(dst, 0x03, byte(len(a.Host)))
		dst = append(dst, a.Host...)
	case ip.To4() != nil:
		dst = append(dst, 0x01)
		dst = append(dst, ip.To4()...)
	default:
		dst = append(dst, 0x04)
		dst = append(dst, ip.To16()...)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(a.Port))
}

// ParseUDPDatagram parses a SOCKS5 UDP datagram (RFC 1928 §7):
// RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA. Fragmented datagrams (FRAG != 0)
// are rejected, which RFC 1928 permits and every common client avoids. The
// address follows the same rules as ReadRequest's.
func ParseUDPDatagram(b []byte) (Addr, []byte, error) {
	if len(b) < 4 {
		return Addr{}, nil, fmt.Errorf("socks5: short UDP datagram")
	}
	if b[2] != 0 {
		return Addr{}, nil, fmt.Errorf("socks5: fragmented UDP datagram")
	}
	r := bytes.NewReader(b[4:])
	a, err := readAddr(r, b[3])
	if err != nil {
		return Addr{}, nil, err
	}
	if a.Port == 0 {
		return Addr{}, nil, fmt.Errorf("socks5: UDP datagram to port 0")
	}
	return a, b[len(b)-r.Len():], nil
}

// AppendUDPDatagram appends a SOCKS5 UDP datagram carrying payload with
// address a (the destination when sent by a client, the source when sent
// back to one).
func AppendUDPDatagram(dst []byte, a Addr, payload []byte) []byte {
	dst = append(dst, 0, 0, 0)
	dst = appendAddr(dst, a)
	return append(dst, payload...)
}

// WriteReply sends a SOCKS5 reply with the given code and bound address
// 0.0.0.0:0. For CONNECT the real local address is on the host side of
// pshield and means nothing inside the sandbox.
func WriteReply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{Version, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// WriteReplyAddr sends a successful reply naming a bound address: for UDP
// ASSOCIATE, the relay address the client must send its datagrams to.
func WriteReplyAddr(w io.Writer, bound Addr) error {
	_, err := w.Write(appendAddr([]byte{Version, ReplySucceeded, 0x00}, bound))
	return err
}

func validDomain(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, c := range name {
		if c <= ' ' || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}
