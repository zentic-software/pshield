// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package bridge implements the request handling used by pshield-bridge: the
// HTTP CONNECT header injector, plus the glue that turns a SOCKS5 CONNECT into
// the same HTTP CONNECT request to pshield-service.
//
// HTTP/1.1 request wire format (RFC 9112 §2.1, §3, §5):
//
//	REQUEST-LINE CRLF        e.g. "CONNECT host:443 HTTP/1.1\r\n"
//	HEADER-FIELD CRLF        e.g. "Host: host:443\r\n"
//	... more headers ...
//	CRLF                     empty line — terminates the header block
//	[ message body ]         absent for CONNECT pre-tunnel
//
// Every line — request line, each header, and the terminator — ends in CRLF
// ("\r\n"). The header block as a whole therefore ends with "\r\n\r\n": the
// CRLF of the last header, immediately followed by the empty CRLF line.
//
// Header injection exploits this fixed terminator: we locate "\r\n\r\n",
// keep everything up to and including the last header's CRLF, splice in new
// "Name: value\r\n" lines, then re-attach the trailing CRLF that closes the
// block. No parsing of individual headers is needed — order is irrelevant
// per RFC 9110 §5.3, and the CONNECT body is empty so we never disturb it.
package bridge

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/zentic-software/pshield/internal/socks5"
)

// InjectHeaders adds X-Pshield-Tool and X-Pshield-Token headers to a raw HTTP
// CONNECT request, dropping any the client sent: they come from the sandboxed
// tool, never from the bridge. The input must contain a complete set of HTTP
// headers terminated by \r\n\r\n.
func InjectHeaders(req []byte, tool, token string) ([]byte, error) {
	end := bytes.Index(req, []byte("\r\n\r\n"))
	if end < 0 {
		return nil, fmt.Errorf("pshield-bridge: malformed HTTP request, no header terminator")
	}

	extra := fmt.Sprintf("X-Pshield-Tool: %s\r\nX-Pshield-Token: %s\r\n", tool, token)

	// req[:end+2]  — everything up to and including the last header's \r\n,
	//                minus the client's identity headers
	// extra        — our injected headers (each ending with \r\n)
	// req[end+2:]  — the final \r\n that closes the header block
	result := make([]byte, 0, len(req)+len(extra))
	for i, line := range bytes.SplitAfter(req[:end+2], []byte("\n")) {
		// A bare-LF blank line would end the header block early for the
		// service's parser, leaving our headers in the tunnel data.
		if i > 0 && len(bytes.TrimRight(line, "\r\n")) == 0 && len(line) > 0 {
			return nil, fmt.Errorf("pshield-bridge: malformed HTTP request, empty header line")
		}
		if i > 0 && isIdentityHeader(line) {
			continue
		}
		result = append(result, line...)
	}
	result = append(result, extra...)
	result = append(result, req[end+2:]...)
	return result, nil
}

// isIdentityHeader reports whether a header line is X-Pshield-Tool or
// X-Pshield-Token, in any case (the service canonicalizes header names).
func isIdentityHeader(line []byte) bool {
	name, _, ok := bytes.Cut(line, []byte(":"))
	if !ok {
		return false
	}
	name = bytes.TrimSpace(name)
	return bytes.EqualFold(name, []byte("X-Pshield-Tool")) || bytes.EqualFold(name, []byte("X-Pshield-Token"))
}

// maxHeaderBytes bounds the header block read by ReadConnectRequest and
// ReadResponseStatus.
const maxHeaderBytes = 65536

// ReadConnectRequest reads an HTTP request header block from br, up to and
// including the empty line that terminates it ("\r\n\r\n"). Bytes the client
// sent after the header block stay buffered in br, so the caller must relay
// from br rather than from the underlying connection.
func ReadConnectRequest(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		line, err := br.ReadSlice('\n')
		buf = append(buf, line...)
		if len(buf) > maxHeaderBytes {
			return nil, fmt.Errorf("pshield-bridge: request headers too large")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("pshield-bridge: reading request: %w", err)
		}
		if bytes.HasSuffix(buf, []byte("\r\n\r\n")) {
			return buf, nil
		}
	}
}

// ReadResponseStatus reads pshield-service's response header block to a
// CONNECT request from br and returns its status code. Bytes after the header
// block (tunnel data) stay buffered in br.
func ReadResponseStatus(br *bufio.Reader) (int, error) {
	hdr, err := ReadConnectRequest(br)
	if err != nil {
		return 0, err
	}
	statusLine, _, _ := strings.Cut(string(hdr), "\r\n")
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0, fmt.Errorf("pshield-bridge: malformed status line %q", statusLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("pshield-bridge: malformed status code in %q", statusLine)
	}
	return code, nil
}

// SOCKSReply maps pshield-service's HTTP status for a CONNECT request onto
// the SOCKS5 reply code sent to a SOCKS client.
func SOCKSReply(status int) byte {
	switch status {
	case http.StatusOK:
		return socks5.ReplySucceeded
	case http.StatusForbidden:
		return socks5.ReplyNotAllowed
	case http.StatusBadGateway:
		return socks5.ReplyHostUnreachable
	default:
		return socks5.ReplyGeneralFailure
	}
}

// ConnectRequest builds the HTTP CONNECT request the bridge sends to
// pshield-service on behalf of a SOCKS5 client or a plain-HTTP request.
// target is "host:port", already validated so it cannot break the request
// line. A non-empty hint ("GET /path") is sent as X-Pshield-Request for the
// audit log; CR and LF are dropped from it.
func ConnectRequest(target, hint string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if hint = strings.NewReplacer("\r", "", "\n", "").Replace(hint); hint != "" {
		fmt.Fprintf(&b, "%s: %s\r\n", RequestHintHeader, hint)
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// RequestHintHeader mirrors proxy.RequestHintHeader (the bridge must not
// import the service-side package).
const RequestHintHeader = "X-Pshield-Request"

// IsConnect reports whether the buffered request in br is a CONNECT, without
// consuming it. Anything else is a plain-HTTP proxy request.
func IsConnect(br *bufio.Reader) bool {
	p, _ := br.Peek(len("CONNECT "))
	return string(p) == "CONNECT "
}

// hopByHop are the headers a proxy must not forward (RFC 9110 §7.6.1), plus
// the proxy-only ones a client sends to its proxy.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Upgrade",
}

// PrepareOriginRequest turns a plain-HTTP proxy request (absolute form,
// "GET http://host[:port]/path") into the request to send to the origin
// through a CONNECT tunnel. It returns the tunnel target ("host:port", port
// 80 when the URL has none) and the audit hint ("GET /path", query omitted
// since it often carries credentials).
//
// Proxy and hop-by-hop headers are removed, and the request is marked
// Connection: close so the origin ends the tunnel after one response: the next
// request then gets its own CONNECT and its own policy check. A WebSocket-style
// upgrade keeps its Connection/Upgrade headers, since the tunnel then carries
// the upgraded stream.
func PrepareOriginRequest(req *http.Request) (target, hint string, err error) {
	if req.URL == nil || req.URL.Scheme != "http" || req.URL.Host == "" {
		return "", "", fmt.Errorf("plain-HTTP proxy requests need an absolute http:// URL")
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "80"
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", "", fmt.Errorf("invalid host in %q", req.URL.Host)
	}
	if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port in %q", req.URL.Host)
	}
	target = net.JoinHostPort(host, port)

	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	hint = req.Method + " " + path

	upgrade := req.Header.Get("Upgrade")
	for _, h := range hopByHop {
		req.Header.Del(h)
	}
	if upgrade != "" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", upgrade)
	} else {
		req.Close = true
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.RequestURI = ""
	return target, hint, nil
}

// HTTPError renders a minimal plain-text error response for a plain-HTTP
// client whose request the bridge or pshield-service refused.
func HTTPError(code int, msg string) []byte {
	body := "pshield: " + msg + "\n"
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body))
}
