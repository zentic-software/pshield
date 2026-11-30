// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package httpproxy provides a minimal HTTP CONNECT client for tunnelling TCP
// connections through an upstream HTTP proxy. It is the HTTP counterpart to the
// socks5 package: both expose a Dial with the same signature so pshield-service
// can pick an upstream proxy protocol without changing its tunnelling code.
package httpproxy

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
)

// Dial connects to targetAddr ("host:port") by issuing an HTTP CONNECT request
// to the upstream HTTP proxy at proxyAddr. Only unauthenticated proxies are
// supported (no Proxy-Authorization header is sent).
func Dial(proxyAddr, targetAddr string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		return nil, fmt.Errorf("httpproxy: invalid target address %q: %w", targetAddr, err)
	}

	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: dial proxy %q: %w", proxyAddr, err)
	}

	// Authority-form request target (host:port), as CONNECT requires (RFC 7231 §4.3.6).
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("httpproxy: write CONNECT: %w", err)
	}

	// http.ReadResponse needs a buffered reader; any bytes it reads past the
	// response headers must survive, so the returned conn reads through br.
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("httpproxy: read CONNECT response: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("httpproxy: CONNECT to %s rejected: %s", targetAddr, resp.Status)
	}

	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn wraps a net.Conn so reads are served from the bufio.Reader used
// to parse the CONNECT response first (in case it buffered tunnel bytes), while
// writes go straight to the underlying connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying connection when it supports it, so a
// tunnel can pass the client's EOF upstream and still read the reply. Without
// it, closeWrite-style callers fall back to Close and cut the reply off.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close() //nolint:staticcheck // QF1008: explicit, like the CloseWrite check above
}
