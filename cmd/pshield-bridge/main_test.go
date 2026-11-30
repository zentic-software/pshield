// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/socks5"
)

// stubService stands in for pshield-service on proxy.sock: it allows CONNECT
// to allowed.example.com:443 (answering 200 and then echoing tunnel bytes)
// and to allowed.example.com:80 (where it then plays the origin server), and
// answers 403 to everything else. Each request it sees, including a
// tunnelled origin request, is sent on reqs.
func stubService(t *testing.T) (sockPath string, reqs chan *http.Request) {
	t.Helper()
	// Short path: AF_UNIX paths are capped at 108 bytes.
	dir, err := os.MkdirTemp("", "pb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sockPath = filepath.Join(dir, "proxy.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	reqs = make(chan *http.Request, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				reqs <- req
				switch req.Host {
				case "allowed.example.com:443":
					io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n") //nolint:errcheck
					io.Copy(conn, br)                                                   //nolint:errcheck
				case "allowed.example.com:80":
					// Play the origin server: record the tunnelled request and answer it.
					io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n") //nolint:errcheck
					origin, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					origin.Body.Close()
					reqs <- origin
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok") //nolint:errcheck
				default:
					io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\n\r\n") //nolint:errcheck
				}
			}(conn)
		}
	}()
	return sockPath, reqs
}

func startBridge(t *testing.T, sockPath string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go serveProxy(ln, proxyConfig{socketPath: sockPath, tool: "probe", token: "tok-1"})
	return ln.Addr().String()
}

func nextReq(t *testing.T, reqs chan *http.Request) *http.Request {
	t.Helper()
	select {
	case r := <-reqs:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("service saw no request")
		return nil
	}
}

func TestSOCKS_AllowedTunnelsWithBridgeHeaders(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := socks5.Dial(addr, "allowed.example.com:443")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	req := nextReq(t, reqs)
	if req.Method != "CONNECT" || req.Host != "allowed.example.com:443" {
		t.Errorf("service saw %s %s", req.Method, req.Host)
	}
	if req.Header.Get("X-Pshield-Tool") != "probe" || req.Header.Get("X-Pshield-Token") != "tok-1" {
		t.Errorf("bridge headers missing: %v", req.Header)
	}

	conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Errorf("echo = %q, %v", buf, err)
	}
}

func TestSOCKS_BlockedMapsToNotAllowed(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	_, err := socks5.Dial(addr, "evil.example.com:443")
	if err == nil || !strings.Contains(err.Error(), "reply code 0x2") {
		t.Errorf("err = %v, want reply code 0x2", err)
	}
	nextReq(t, reqs)
}

// A refused SOCKS command never reaches the service.
func TestSOCKS_BindRefusedLocally(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))                               //nolint:errcheck
	conn.Write([]byte{0x05, 0x01, 0x00, 0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80}) //nolint:errcheck
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[3] != socks5.ReplyCommandNotSupported {
		t.Errorf("reply = %x, want command not supported", reply)
	}
	select {
	case r := <-reqs:
		t.Errorf("service saw %s %s for a BIND", r.Method, r.Host)
	case <-time.After(100 * time.Millisecond):
	}
}

// Bytes an HTTP client sends right behind the CONNECT header block (without
// waiting for the 200) must reach the tunnel, not be dropped.
func TestHTTPConnect_KeepsEarlyData(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))                                                              //nolint:errcheck
	io.WriteString(conn, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\n\r\nEARLY") //nolint:errcheck

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("status = %q, %v", status, err)
	}
	br.ReadString('\n') //nolint:errcheck // blank line ending the response headers
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "EARLY" {
		t.Errorf("echo = %q, %v", buf, err)
	}
	if req := nextReq(t, reqs); req.Header.Get("X-Pshield-Token") != "tok-1" {
		t.Errorf("bridge token missing: %v", req.Header)
	}
}

// A plain-HTTP proxy request becomes a CONNECT to host:80 (with the audit
// hint) and an origin-form request through the tunnel, without the bridge's
// token or the client's proxy headers.
func TestPlainHTTP_TunnelledAsConnect(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))                                                               //nolint:errcheck
	io.WriteString(conn, "GET http://allowed.example.com/pkg?sig=secret HTTP/1.1\r\nHost: allowed.example.com\r\n"+ //nolint:errcheck
		"Proxy-Authorization: Basic eA==\r\nProxy-Connection: keep-alive\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("response = %d %q", resp.StatusCode, body)
	}

	connect := nextReq(t, reqs)
	if connect.Method != "CONNECT" || connect.Host != "allowed.example.com:80" {
		t.Errorf("service saw %s %s", connect.Method, connect.Host)
	}
	if connect.Header.Get("X-Pshield-Request") != "GET /pkg" || connect.Header.Get("X-Pshield-Token") != "tok-1" {
		t.Errorf("CONNECT headers = %v", connect.Header)
	}
	origin := nextReq(t, reqs)
	if origin.RequestURI != "/pkg?sig=secret" {
		t.Errorf("origin request URI = %q, want origin form", origin.RequestURI)
	}
	for _, h := range []string{"X-Pshield-Token", "X-Pshield-Tool", "Proxy-Authorization", "Proxy-Connection"} {
		if origin.Header.Get(h) != "" {
			t.Errorf("%s reached the origin", h)
		}
	}
	if !origin.Close {
		t.Error("origin request should carry Connection: close")
	}
}

func TestPlainHTTP_BlockedIs403(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))                                               //nolint:errcheck
	io.WriteString(conn, "GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n") //nolint:errcheck
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 403 || !strings.Contains(string(body), "blocked by policy") {
		t.Errorf("response = %d %q", resp.StatusCode, body)
	}
	if r := nextReq(t, reqs); r.Host != "evil.example.com:80" {
		t.Errorf("service saw %s", r.Host)
	}
}

// https:// in absolute form must use CONNECT; the bridge refuses it locally.
func TestPlainHTTP_HTTPSAbsoluteFormRejected(t *testing.T) {
	sockPath, reqs := stubService(t)
	addr := startBridge(t, sockPath)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))                                                      //nolint:errcheck
	io.WriteString(conn, "GET https://allowed.example.com/ HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n") //nolint:errcheck
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 400 {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	select {
	case r := <-reqs:
		t.Errorf("service saw %s %s", r.Method, r.Host)
	case <-time.After(100 * time.Millisecond):
	}
}

func runConnectWith(t *testing.T, env map[string]string, args []string, stdin string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := runConnect(args, func(k string) string { return env[k] }, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

// connect relays stdin/stdout through the bridge, over SOCKS5 (ALL_PROXY)
// or HTTP CONNECT (HTTPS_PROXY), either spelling.
func TestConnect_Relays(t *testing.T) {
	sockPath, _ := stubService(t)
	addr := startBridge(t, sockPath)
	for _, env := range []map[string]string{
		{"ALL_PROXY": "socks5h://" + addr},
		{"all_proxy": "socks5h://" + addr},
		{"HTTPS_PROXY": "http://" + addr},
	} {
		code, out, errOut := runConnectWith(t, env, []string{"allowed.example.com", "443"}, "ping")
		if code != 0 || out != "ping" {
			t.Errorf("%v: code=%d out=%q stderr=%q", env, code, out, errOut)
		}
	}
}

func TestConnect_Blocked(t *testing.T) {
	sockPath, _ := stubService(t)
	addr := startBridge(t, sockPath)
	for _, env := range []map[string]string{
		{"ALL_PROXY": "socks5h://" + addr},
		{"HTTPS_PROXY": "http://" + addr},
	} {
		code, _, errOut := runConnectWith(t, env, []string{"evil.example.com", "22"}, "")
		if code != 1 || !strings.Contains(errOut, "evil.example.com:22 blocked by policy") {
			t.Errorf("%v: code=%d stderr=%q", env, code, errOut)
		}
	}
}

func TestConnect_Usage(t *testing.T) {
	if code, _, _ := runConnectWith(t, nil, []string{"host"}, ""); code != 2 {
		t.Errorf("code = %d, want 2", code)
	}
	if code, _, errOut := runConnectWith(t, nil, []string{"host", "22"}, ""); code != 1 || !strings.Contains(errOut, "neither ALL_PROXY nor HTTPS_PROXY") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

// The token arrives on a descriptor, trimmed; an empty one is refused.
func TestReadToken(t *testing.T) {
	for in, want := range map[string]string{"tok-1\n": "tok-1", "": "", "  \n": ""} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.WriteString(in) //nolint:errcheck
		w.Close()
		got, err := readToken(r)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("readToken(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := readToken(nil); err == nil {
		t.Error("nil descriptor accepted")
	}
}
