// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package bridge

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/socks5"
)

func TestInjectHeaders_Basic(t *testing.T) {
	req := []byte("CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n")
	got, err := InjectHeaders(req, "npm", "test-token-123")
	if err != nil {
		t.Fatal(err)
	}

	want := "CONNECT registry.npmjs.org:443 HTTP/1.1\r\n" +
		"Host: registry.npmjs.org:443\r\n" +
		"X-Pshield-Tool: npm\r\n" +
		"X-Pshield-Token: test-token-123\r\n" +
		"\r\n"
	if string(got) != want {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
}

func TestInjectHeaders_PreservesExistingHeaders(t *testing.T) {
	req := []byte("CONNECT example.com:443 HTTP/1.1\r\n" +
		"Host: example.com:443\r\n" +
		"User-Agent: curl/7.88\r\n" +
		"Proxy-Connection: Keep-Alive\r\n" +
		"\r\n")
	got, err := InjectHeaders(req, "pip", "abc-def")
	if err != nil {
		t.Fatal(err)
	}

	s := string(got)
	if !strings.Contains(s, "User-Agent: curl/7.88\r\n") {
		t.Error("existing User-Agent header not preserved")
	}
	if !strings.Contains(s, "X-Pshield-Tool: pip\r\n") {
		t.Error("X-Pshield-Tool header missing")
	}
	if !strings.Contains(s, "X-Pshield-Token: abc-def\r\n") {
		t.Error("X-Pshield-Token header missing")
	}
	if !strings.HasSuffix(s, "\r\n\r\n") {
		t.Error("response must end with \\r\\n\\r\\n")
	}
}

// The tool's own identity headers are dropped, whatever their case or
// spacing, so the service sees the bridge's alone.
func TestInjectHeaders_DropsClientIdentityHeaders(t *testing.T) {
	req := []byte("CONNECT example.com:443 HTTP/1.1\r\n" +
		"X-Pshield-Token: forged\r\n" +
		"Host: example.com:443\r\n" +
		"x-pshield-tool: other\r\n" +
		"X-PSHIELD-TOKEN :forged2\n" +
		"X-Pshield-Request: GET /\r\n" +
		"\r\n")
	got, err := InjectHeaders(req, "npm", "real")
	if err != nil {
		t.Fatal(err)
	}
	want := "CONNECT example.com:443 HTTP/1.1\r\n" +
		"Host: example.com:443\r\n" +
		"X-Pshield-Request: GET /\r\n" +
		"X-Pshield-Tool: npm\r\n" +
		"X-Pshield-Token: real\r\n" +
		"\r\n"
	if string(got) != want {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
}

// A bare-LF blank line ends the header block for the service's parser, which
// would leave the bridge's headers in the tunnel data.
func TestInjectHeaders_EarlyBlankLineRefused(t *testing.T) {
	for _, req := range []string{
		"CONNECT h:443 HTTP/1.1\nHost: h:443\n\nX-Pshield-Token: forged\r\n\r\n",
		"CONNECT h:443 HTTP/1.1\r\nHost: h:443\n\r\nX-Pshield-Token: forged\r\n\r\n",
	} {
		if _, err := InjectHeaders([]byte(req), "npm", "real"); err == nil {
			t.Errorf("expected error for %q", req)
		}
	}
}

func TestInjectHeaders_MalformedRequest(t *testing.T) {
	_, err := InjectHeaders([]byte("CONNECT example.com:443 HTTP/1.1\r\n"), "npm", "tok")
	if err == nil {
		t.Error("expected error for missing header terminator")
	}
}

func TestInjectHeaders_MinimalRequest(t *testing.T) {
	req := []byte("CONNECT h:443 HTTP/1.1\r\n\r\n")
	got, err := InjectHeaders(req, "claude", "my-token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "X-Pshield-Tool: claude") {
		t.Error("tool header missing from minimal request")
	}
}

func TestReadConnectRequest_ReadsUntilTerminator(t *testing.T) {
	data := "CONNECT host:443 HTTP/1.1\r\nHost: host:443\r\n\r\n"
	got, err := ReadConnectRequest(bufio.NewReader(strings.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Errorf("got %q, want %q", got, data)
	}
}

// Bytes the client sends right after the header block (e.g. a TLS ClientHello
// sent without waiting for the 200) must stay readable, not be dropped.
func TestReadConnectRequest_KeepsBytesAfterHeaders(t *testing.T) {
	hdr := "CONNECT host:443 HTTP/1.1\r\n\r\n"
	br := bufio.NewReader(strings.NewReader(hdr + "early-data"))
	got, err := ReadConnectRequest(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != hdr {
		t.Errorf("header = %q, want %q", got, hdr)
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "early-data" {
		t.Errorf("leftover = %q, want %q", rest, "early-data")
	}
}

func TestReadConnectRequest_LongHeaderLine(t *testing.T) {
	// A single header line longer than bufio's default 4096-byte buffer.
	data := "CONNECT h:443 HTTP/1.1\r\nX-Long: " + strings.Repeat("a", 10000) + "\r\n\r\n"
	got, err := ReadConnectRequest(bufio.NewReader(strings.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Errorf("got %d bytes, want %d", len(got), len(data))
	}
}

func TestReadConnectRequest_TooLarge(t *testing.T) {
	// Send more than 65536 bytes without a terminator
	huge := strings.Repeat("X-Header: value\r\n", 4097) // > 65536 bytes
	_, err := ReadConnectRequest(bufio.NewReader(strings.NewReader(huge)))
	if err == nil {
		t.Error("expected error for oversized headers")
	}
}

func TestReadConnectRequest_EOFBeforeTerminator(t *testing.T) {
	_, err := ReadConnectRequest(bufio.NewReader(strings.NewReader("CONNECT h:443 HTTP/1.1\r\n")))
	if err == nil {
		t.Error("expected error for truncated request")
	}
}

func TestReadResponseStatus(t *testing.T) {
	cases := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"HTTP/1.1 200 Connection Established\r\n\r\n", 200, false},
		{"HTTP/1.1 403 Forbidden\r\n\r\n", 403, false},
		{"HTTP/1.1 502 Bad Gateway\r\n\r\n", 502, false},
		{"SSH-2.0-x\r\n\r\n", 0, true},
		{"HTTP/1.1 abc\r\n\r\n", 0, true},
		{"HTTP/1.1 200 OK\r\n", 0, true},
	}
	for _, c := range cases {
		got, err := ReadResponseStatus(bufio.NewReader(strings.NewReader(c.in)))
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("ReadResponseStatus(%q) = %d, %v; want %d, err=%v", c.in, got, err, c.want, c.wantErr)
		}
	}
}

func TestReadResponseStatus_KeepsTunnelData(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-OpenSSH"))
	if _, err := ReadResponseStatus(br); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "SSH-2.0-OpenSSH" {
		t.Errorf("leftover = %q", rest)
	}
}

func TestSOCKSReply(t *testing.T) {
	cases := map[int]byte{
		200: socks5.ReplySucceeded,
		403: socks5.ReplyNotAllowed,
		502: socks5.ReplyHostUnreachable,
		400: socks5.ReplyGeneralFailure,
		500: socks5.ReplyGeneralFailure,
	}
	for status, want := range cases {
		if got := SOCKSReply(status); got != want {
			t.Errorf("SOCKSReply(%d) = %#x, want %#x", status, got, want)
		}
	}
}

func TestConnectRequest_InjectsCleanly(t *testing.T) {
	got, err := InjectHeaders(ConnectRequest("[2001:db8::1]:22", ""), "probe", "tok")
	if err != nil {
		t.Fatal(err)
	}
	want := "CONNECT [2001:db8::1]:22 HTTP/1.1\r\nHost: [2001:db8::1]:22\r\n" +
		"X-Pshield-Tool: probe\r\nX-Pshield-Token: tok\r\n\r\n"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func parseReq(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestPrepareOriginRequest(t *testing.T) {
	req := parseReq(t, "GET http://example.com/a%20b/c?token=secret HTTP/1.1\r\nHost: example.com\r\n"+
		"Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic eA==\r\nKeep-Alive: 5\r\nAccept: */*\r\n\r\n")
	target, hint, err := PrepareOriginRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:80" {
		t.Errorf("target = %q, want example.com:80", target)
	}
	if hint != "GET /a%20b/c" {
		t.Errorf("hint = %q (the query must not be logged)", hint)
	}
	var out strings.Builder
	if err := req.Write(&out); err != nil {
		t.Fatal(err)
	}
	wire := out.String()
	if !strings.HasPrefix(wire, "GET /a%20b/c?token=secret HTTP/1.1\r\nHost: example.com\r\n") {
		t.Errorf("request not in origin form:\n%s", wire)
	}
	for _, gone := range []string{"Proxy-Connection", "Proxy-Authorization", "Keep-Alive"} {
		if strings.Contains(wire, gone) {
			t.Errorf("%s forwarded to the origin:\n%s", gone, wire)
		}
	}
	if !strings.Contains(wire, "Connection: close\r\n") || !strings.Contains(wire, "Accept: */*\r\n") {
		t.Errorf("want Connection: close and end-to-end headers kept:\n%s", wire)
	}
}

func TestPrepareOriginRequest_PortsAndIPv6(t *testing.T) {
	cases := map[string]string{
		"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n": "example.com:8080",
		"GET http://[2001:db8::1]/ HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n":       "[2001:db8::1]:80",
		"POST http://10.0.0.5:3000 HTTP/1.1\r\nHost: 10.0.0.5:3000\r\n\r\n":       "10.0.0.5:3000",
	}
	for raw, want := range cases {
		target, _, err := PrepareOriginRequest(parseReq(t, raw))
		if err != nil || target != want {
			t.Errorf("%q: target = %q, %v; want %q", raw, target, err, want)
		}
	}
}

func TestPrepareOriginRequest_KeepsUpgrade(t *testing.T) {
	req := parseReq(t, "GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if _, _, err := PrepareOriginRequest(req); err != nil {
		t.Fatal(err)
	}
	if req.Close || req.Header.Get("Upgrade") != "websocket" || req.Header.Get("Connection") != "Upgrade" {
		t.Errorf("upgrade headers not kept: close=%v %v", req.Close, req.Header)
	}
}

func TestPrepareOriginRequest_Rejects(t *testing.T) {
	for _, raw := range []string{
		"GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n",                 // origin form: not a proxy request
		"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",      // https must use CONNECT
		"GET http://example.com:99999/ HTTP/1.1\r\nHost: example.com\r\n\r\n", // bad port
		"GET http://example.com:0/ HTTP/1.1\r\nHost: example.com\r\n\r\n",     // bad port
	} {
		if _, _, err := PrepareOriginRequest(parseReq(t, raw)); err == nil {
			t.Errorf("%q: accepted", raw)
		}
	}
}

func TestConnectRequest_Hint(t *testing.T) {
	got := string(ConnectRequest("example.com:80", "GET /x\r\nX-Pshield-Token: forged"))
	want := "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\nX-Pshield-Request: GET /xX-Pshield-Token: forged\r\n\r\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestIsConnect(t *testing.T) {
	for raw, want := range map[string]bool{
		"CONNECT h:443 HTTP/1.1\r\n\r\n": true,
		"GET http://h/ HTTP/1.1\r\n\r\n": false,
		"CONN":                           false,
	} {
		if got := IsConnect(bufio.NewReader(strings.NewReader(raw))); got != want {
			t.Errorf("IsConnect(%q) = %v", raw, got)
		}
	}
}
