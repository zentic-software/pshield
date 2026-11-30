// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/sandbox"
)

// testHandler creates a Handler with a temp config dir, token dir, and stub dialer.
func testHandler(t *testing.T, toolPolicy, token, toolName string, dialFn Dialer) *Handler {
	t.Helper()
	cfgDir := t.TempDir()
	tokenDir := t.TempDir()

	if toolPolicy != "" {
		writeFile(t, cfgDir, toolName+".yaml", toolPolicy)
	}
	if token != "" {
		writeFile(t, tokenDir, token, toolName)
		writeLease(t, tokenDir, token)
	}

	if dialFn == nil {
		dialFn = func(_, _ string) (net.Conn, error) {
			return nil, fmt.Errorf("stub: no upstream")
		}
	}

	return &Handler{
		ConfigDir:     cfgDir,
		TokenDir:      tokenDir,
		UpstreamProxy: "127.0.0.1:0", // unused with stub dialer, but non-empty so Dial is exercised
		Logger:        log.New(io.Discard, "", 0),
		Dial:          dialFn,
	}
}

// writeLease registers this test process as the run's live launcher, which
// validateToken requires (see Reap).
func writeLease(t *testing.T, tokenDir, token string) {
	t.Helper()
	self, err := sandbox.SelfProcID()
	if err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteLease(tokenDir, token, sandbox.Lease{Launcher: self}); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// handleRequest sends a CONNECT request through the handler via an in-process
// pipe and returns the HTTP status line (e.g. "200 Connection Established").
// It reads only the first response line, then closes the connection.
// For a 200 response the body is the tunnel stream; we must not consume it.
func handleRequest(t *testing.T, h *Handler, connectTarget, tool, token string) string {
	t.Helper()

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Handle(serverConn)
	}()

	// Send CONNECT request.
	fmt.Fprintf(clientConn,
		"CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Pshield-Tool: %s\r\nX-Pshield-Token: %s\r\n\r\n",
		connectTarget, connectTarget, tool, token)

	// Read only the first response line; avoid consuming the tunnel body.
	sc := bufio.NewScanner(clientConn)
	var statusLine string
	if sc.Scan() {
		statusLine = sc.Text() // e.g. "HTTP/1.1 200 Connection Established"
	}

	clientConn.Close()
	<-done
	return statusLine
}

func TestHandle_AllowedConnection(t *testing.T) {
	const token = "good-token"

	// Create a mock upstream that discards all data.
	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, token, "npm", func(_, _ string) (net.Conn, error) {
		return upstreamClient, nil
	})

	status := handleRequest(t, h, "registry.npmjs.org:443", "npm", token)
	if !strings.Contains(status, "200") {
		t.Errorf("expected 200, got %q", status)
	}
}

func TestHandle_BlockedByAllowlist(t *testing.T) {
	const token = "tok"
	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, token, "npm", nil)

	status := handleRequest(t, h, "evil.example:443", "npm", token)
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403 for non-allowed host, got %q", status)
	}
}

func TestHandle_InvalidToken(t *testing.T) {
	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, "real-token", "npm", nil)

	status := handleRequest(t, h, "registry.npmjs.org:443", "npm", "wrong-token")
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403 for invalid token, got %q", status)
	}
}

// A valid token works only under the tool it was issued for.
func TestHandle_TokenOfAnotherTool(t *testing.T) {
	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, "npm-token", "npm", nil)
	writeFile(t, h.ConfigDir, "pip.yaml", "network:\n  allow:\n    - \"tcp://registry.npmjs.org:443\"\n")

	if status := handleRequest(t, h, "registry.npmjs.org:443", "pip", "npm-token"); !strings.Contains(status, "403") {
		t.Errorf("token under another tool's name: expected 403, got %q", status)
	}
}

// The bridge sends each identity header once. A second value can only come
// from the tool, so the request fails whichever value comes first.
func TestHandle_DuplicateIdentityHeadersRejected(t *testing.T) {
	const token = "good-token"
	upstream := func(_, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go io.Copy(io.Discard, s) //nolint:errcheck
		return c, nil
	}
	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, token, "npm", upstream)

	for name, headers := range map[string]string{
		"token twice":          "X-Pshield-Tool: npm\r\nX-Pshield-Token: forged\r\nX-Pshield-Token: " + token + "\r\n",
		"token twice reversed": "X-Pshield-Tool: npm\r\nX-Pshield-Token: " + token + "\r\nx-pshield-token: forged\r\n",
		"tool twice":           "X-Pshield-Tool: pip\r\nX-Pshield-Tool: npm\r\nX-Pshield-Token: " + token + "\r\n",
		"token list":           "X-Pshield-Tool: npm\r\nX-Pshield-Token: " + token + ", forged\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.Handle(serverConn)
			}()
			fmt.Fprintf(clientConn, "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n%s\r\n", headers)
			sc := bufio.NewScanner(clientConn)
			sc.Scan()
			clientConn.Close()
			<-done
			if !strings.Contains(sc.Text(), "403") {
				t.Errorf("expected 403, got %q", sc.Text())
			}
		})
	}
}

func TestHandle_RawIPBlocked(t *testing.T) {
	const token = "tok"
	// No IP entries in allow — raw IPs are blocked by default.
	h := testHandler(t, `
network:
  allow:
    - "tcp://*.npmjs.org:443"
`, token, "npm", nil)

	status := handleRequest(t, h, "1.2.3.4:443", "npm", token)
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403 for raw IP not in allow list, got %q", status)
	}
}

func TestHandle_UnlistedPortBlocked(t *testing.T) {
	const token = "tok"
	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, token, "npm", nil)

	status := handleRequest(t, h, "registry.npmjs.org:80", "npm", token)
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403 for a port the entry does not list, got %q", status)
	}
}

func TestHandle_ListedPortAllowed(t *testing.T) {
	const token = "tok"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:443"
`, token, "npm", func(_, _ string) (net.Conn, error) {
		return upstreamClient, nil
	})

	status := handleRequest(t, h, "registry.npmjs.org:443", "npm", token)
	if !strings.Contains(status, "200") {
		t.Errorf("expected 200 for the listed port, got %q", status)
	}
}

func TestHandle_NonCONNECTMethod(t *testing.T) {
	h := testHandler(t, "", "", "npm", nil)

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.Handle(serverConn)
	}()

	fmt.Fprint(clientConn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")

	br := bufio.NewReader(clientConn)
	resp, err := http.ReadResponse(br, nil)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("expected 405, got %d", resp.StatusCode)
		}
	}

	clientConn.Close()
	<-done
}

func TestHandle_NoProxy_DirectDial(t *testing.T) {
	const token = "tok"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://git.example.internal:443"
`, token, "conda", func(_, _ string) (net.Conn, error) {
		return nil, fmt.Errorf("SOCKS5 should not be called for NO_PROXY host")
	})
	h.NoProxy = "127.0.0.1,localhost,git.example.internal"
	h.DirectDial = func(_ string) (net.Conn, error) { return upstreamClient, nil }

	status := handleRequest(t, h, "git.example.internal:443", "conda", token)
	if !strings.Contains(status, "200") {
		t.Errorf("expected 200 via direct dial for NO_PROXY host, got %q", status)
	}
}

func TestHandle_NoUpstreamProxy_DirectDial(t *testing.T) {
	const token = "tok"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://git.example.internal:443"
`, token, "conda", func(_, _ string) (net.Conn, error) {
		return nil, fmt.Errorf("upstream Dial must not be called when no upstream proxy is configured")
	})
	h.UpstreamProxy = "" // no upstream proxy → everything dialled directly
	h.DirectDial = func(_ string) (net.Conn, error) { return upstreamClient, nil }

	status := handleRequest(t, h, "git.example.internal:443", "conda", token)
	if !strings.Contains(status, "200") {
		t.Errorf("expected 200 via direct dial with no upstream proxy, got %q", status)
	}
}

func TestHandle_NoUpstreamProxy_StillEnforcesAllowlist(t *testing.T) {
	const token = "tok"
	h := testHandler(t, `
network:
  allow:
    - "tcp://allowed.example.com:443"
`, token, "conda", nil)
	h.UpstreamProxy = ""
	h.DirectDial = func(_ string) (net.Conn, error) {
		return nil, fmt.Errorf("should not reach dial for blocked host")
	}

	status := handleRequest(t, h, "blocked.example.com:443", "conda", token)
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403: blocked host must stay blocked even in direct mode, got %q", status)
	}
}

func TestHandle_NoProxy_CIDR(t *testing.T) {
	const token = "tok"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://192.0.2.200:443"
`, token, "conda", func(_, _ string) (net.Conn, error) {
		return nil, fmt.Errorf("SOCKS5 should not be called for NO_PROXY host")
	})
	h.NoProxy = "192.0.2.0/24"
	h.DirectDial = func(_ string) (net.Conn, error) { return upstreamClient, nil }

	status := handleRequest(t, h, "192.0.2.200:443", "conda", token)
	if !strings.Contains(status, "200") {
		t.Errorf("expected 200 via direct dial for CIDR NO_PROXY match, got %q", status)
	}
}

func TestHandle_NoProxy_StillEnforcesAllowlist(t *testing.T) {
	const token = "tok"
	h := testHandler(t, `
network:
  allow:
    - "tcp://allowed.example.com:443"
`, token, "conda", nil)
	h.NoProxy = "blocked.example.com"
	h.DirectDial = func(_ string) (net.Conn, error) {
		return nil, fmt.Errorf("should not reach dial for blocked host")
	}

	status := handleRequest(t, h, "blocked.example.com:443", "conda", token)
	if !strings.Contains(status, "403") {
		t.Errorf("expected 403: NO_PROXY host not in allowlist should still be blocked, got %q", status)
	}
}

func TestIsNoProxy(t *testing.T) {
	cases := []struct {
		noProxy  string
		hostname string
		want     bool
	}{
		{"git.example.internal", "git.example.internal", true},
		{"git.example.internal", "GIT.EXAMPLE.INTERNAL", true}, // case-insensitive
		{"git.example.internal", "other.example", false},
		{"192.0.2.200", "192.0.2.200", true},
		{"192.0.2.200", "192.0.2.201", false},
		{"192.0.2.0/24", "192.0.2.200", true},
		{"192.168.0.0/16", "10.0.0.1", false},
		{".example.com", "foo.example.com", true},
		{".example.com", "example.com", true},
		{".example.com", "notexample.com", false},
		{"127.0.0.1,localhost,git.example.internal", "git.example.internal", true},
		{"127.0.0.1,localhost,git.example.internal", "evil.example", false},
		{"", "anything.example", false},
	}
	for _, c := range cases {
		h := &Handler{NoProxy: c.noProxy}
		got := h.isNoProxy(c.hostname)
		if got != c.want {
			t.Errorf("isNoProxy(%q) for host %q: got %v, want %v", c.noProxy, c.hostname, got, c.want)
		}
	}
}

// The launcher writes a per-token sidecar with the resolved (post-include,
// post-workspace) allow list. The proxy must use it instead of the YAML's
// network.allow so workspace overrides — both append and overwrite — take
// effect at runtime.
func TestHandle_NetworkSidecar_OverridesYAML(t *testing.T) {
	const token = "ws-tok"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://yaml-only.example.com:443"
`, token, "npm", func(_, _ string) (net.Conn, error) {
		return upstreamClient, nil
	})

	// Sidecar replaces the YAML's allow list with a different host.
	if err := sandbox.WriteNetworkPolicy(h.TokenDir, token, []string{"tcp://workspace-added.example.com:443"}); err != nil {
		t.Fatal(err)
	}

	// Sidecar host is allowed.
	if status := handleRequest(t, h, "workspace-added.example.com:443", "npm", token); !strings.Contains(status, "200") {
		t.Errorf("workspace-added host: expected 200, got %q", status)
	}
	// YAML-only host is now blocked because the sidecar replaced the list.
	if status := handleRequest(t, h, "yaml-only.example.com:443", "npm", token); !strings.Contains(status, "403") {
		t.Errorf("yaml-only host: expected 403 (sidecar replaces YAML), got %q", status)
	}
}

// An empty sidecar is "deny all": the file exists, so the proxy uses it
// over the YAML, but it has zero entries. Distinguishes "intentional
// deny-all override" from "no sidecar — fall back to YAML".
func TestHandle_NetworkSidecar_EmptyMeansDenyAll(t *testing.T) {
	const token = "ws-tok-deny"
	h := testHandler(t, `
network:
  allow:
    - "tcp://yaml-only.example.com:443"
`, token, "npm", nil)

	if err := sandbox.WriteNetworkPolicy(h.TokenDir, token, nil); err != nil {
		t.Fatal(err)
	}

	if status := handleRequest(t, h, "yaml-only.example.com:443", "npm", token); !strings.Contains(status, "403") {
		t.Errorf("expected 403 with empty sidecar, got %q", status)
	}
}

// When the run has no sidecar, the proxy must fall back to the YAML's allow
// list rather than failing.
func TestHandle_NetworkSidecar_MissingFallsBackToYAML(t *testing.T) {
	const token = "no-sidecar"

	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream)
		upstream.Close()
	}()

	h := testHandler(t, `
network:
  allow:
    - "tcp://yaml-only.example.com:443"
`, token, "npm", func(_, _ string) (net.Conn, error) {
		return upstreamClient, nil
	})

	if status := handleRequest(t, h, "yaml-only.example.com:443", "npm", token); !strings.Contains(status, "200") {
		t.Errorf("expected 200 falling back to YAML, got %q", status)
	}
}

// A profile started by path has no installed YAML: the sidecars are the run's
// whole policy, and the log names the file it came from.
func TestHandle_NetworkSidecar_NoInstalledProfile(t *testing.T) {
	const token, profile = "tok", "/etc/pshield/actions/abc/build/def/step.yaml"
	h, logs := logHandler(t, "", token, "step", func(_, _ string) (net.Conn, error) { return discardingUpstream(), nil })
	if err := sandbox.WriteNetworkPolicy(h.TokenDir, token, []string{"tcp://allowed.example.com:443"}); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteProfilePath(h.TokenDir, token, profile); err != nil {
		t.Fatal(err)
	}

	if status := handleRequest(t, h, "allowed.example.com:443", "step", token); !strings.Contains(status, "200") {
		t.Errorf("listed host: expected 200, got %q", status)
	}
	if status := handleRequest(t, h, "evil.example.com:443", "step", token); !strings.Contains(status, "403") {
		t.Errorf("unlisted host: expected 403, got %q", status)
	}
	out := logs.String()
	for _, want := range []string{
		`ALLOWED tool=step run=` + runTok + ` host=allowed.example.com:443 proto=tcp rule="tcp://allowed.example.com:443" route=upstream profile=` + profile + ` ts=`,
		`BLOCKED tool=step run=` + runTok + ` host=evil.example.com:443 detail=not_in_allowlist proto=tcp profile=` + profile + ` ts=`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
}

// An installed profile of the same name is a different file: neither its list
// nor its path applies to a run that recorded its own.
func TestHandle_NetworkSidecar_LogsTheRunsOwnProfile(t *testing.T) {
	const token, profile = "tok", "/opt/own/npm.yaml"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://yaml-only.example.com:443"
`, token, "npm", nil)
	if err := sandbox.WriteNetworkPolicy(h.TokenDir, token, nil); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.WriteProfilePath(h.TokenDir, token, profile); err != nil {
		t.Fatal(err)
	}

	if status := handleRequest(t, h, "yaml-only.example.com:443", "npm", token); !strings.Contains(status, "403") {
		t.Errorf("expected 403, got %q", status)
	}
	if out := logs.String(); !strings.Contains(out, " profile="+profile+" ") {
		t.Errorf("log should name %s:\n%s", profile, out)
	}
}

// With no sidecar and no YAML there is no policy, and the connection fails.
func TestHandle_NoSidecarNoProfile_FailsClosed(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, "", token, "npm", nil)

	if status := handleRequest(t, h, "registry.npmjs.org:443", "npm", token); !strings.Contains(status, "500") {
		t.Errorf("expected 500, got %q", status)
	}
	if out := logs.String(); !strings.Contains(out, "detail=policy_load:") {
		t.Errorf("log should report policy_load:\n%s", out)
	}
}

func TestProfileField(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/pshield/npm.yaml": "/etc/pshield/npm.yaml",
		"/opt/my tools/a.yaml":  `"/opt/my tools/a.yaml"`,
		"/tmp/a\nALLOWED x":     `"/tmp/a\nALLOWED x"`,
	} {
		if got := profileField(in); got != want {
			t.Errorf("profileField(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestValidateToken_PathTraversal(t *testing.T) {
	h := testHandler(t, "", "", "npm", nil)

	// These should all return false without panicking or reading arbitrary files
	cases := []struct{ token, tool string }{
		{"../etc/passwd", "npm"},
		{"../secrets", "npm"},
		{"good-token", "../npm"},
		{"good-token", "npm/evil"},
	}
	for _, c := range cases {
		if h.validateToken(c.token, c.tool) {
			t.Errorf("validateToken(%q, %q) should return false", c.token, c.tool)
		}
	}
}

// logHandler is testHandler with the audit log captured.
func logHandler(t *testing.T, toolPolicy, token, toolName string, dialFn Dialer) (*Handler, *strings.Builder) {
	t.Helper()
	h := testHandler(t, toolPolicy, token, toolName, dialFn)
	var buf strings.Builder
	h.Logger = log.New(&lockedWriter{w: &buf}, "", 0)
	return h, &buf
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func discardingUpstream() net.Conn {
	upstream, upstreamClient := net.Pipe()
	go func() {
		io.Copy(io.Discard, upstream) //nolint:errcheck
		upstream.Close()
	}()
	return upstreamClient
}

// A host matched by an entry for another port is reported as
// port_not_allowed; an unknown host as not_in_allowlist.
func TestHandle_BlockDetails(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://registry.npmjs.org:[443,8443]"
`, token, "npm", nil)

	handleRequest(t, h, "registry.npmjs.org:80", "npm", token)
	handleRequest(t, h, "evil.example.com:443", "npm", token)
	out := logs.String()
	for _, want := range []string{
		"BLOCKED tool=npm run=" + runTok + " host=registry.npmjs.org:80 detail=port_not_allowed proto=tcp",
		"BLOCKED tool=npm run=" + runTok + " host=evil.example.com:443 detail=not_in_allowlist proto=tcp",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
}

// ALLOWED names the matching rule and the route; CLOSED reports byte counts.
func TestHandle_AuditFields(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://*.npmjs.org:[80,443]"
`, token, "npm", func(_, _ string) (net.Conn, error) { return discardingUpstream(), nil })

	handleRequest(t, h, "registry.npmjs.org:443", "npm", token)
	out := logs.String()
	for _, want := range []string{
		`ALLOWED tool=npm run=` + runTok + ` host=registry.npmjs.org:443 proto=tcp rule="tcp://*.npmjs.org:[80,443]" route=upstream profile=`,
		"CLOSED tool=npm run=" + runTok + " host=registry.npmjs.org:443 proto=tcp bytes_out=",
		" bytes_in=",
		" duration=",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
}

// Direct dials log route=direct and the peer address actually connected to.
func TestHandle_DirectRouteLogsPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			io.Copy(io.Discard, c) //nolint:errcheck
			c.Close()
		}
	}()

	const token = "tok"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://intranet.example.internal:443"
`, token, "tool", nil)
	h.UpstreamProxy = ""
	// Stands in for GuardedDial, which would refuse the loopback test server.
	h.DirectDial = func(string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }

	handleRequest(t, h, "intranet.example.internal:443", "tool", token)
	if want := "route=direct peer=" + ln.Addr().String(); !strings.Contains(logs.String(), want) {
		t.Errorf("log missing %q:\n%s", want, logs.String())
	}
}

// Loopback, link-local and similar targets are refused even when an allow
// entry covers them: as IP literals before any dial, and on direct dials
// when a hostname resolves to one (GuardedDial).
func TestHandle_ForbiddenAddress(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://127.0.0.0/8:*"
    - "tcp://169.254.0.0/16:*"
    - "tcp://localhost.example.internal:5432"
`, token, "tool", func(_, _ string) (net.Conn, error) {
		t.Error("upstream must not be dialled for a forbidden literal")
		return nil, fmt.Errorf("unreachable")
	})
	for _, target := range []string{"127.0.0.1:5432", "169.254.169.254:80"} {
		if status := handleRequest(t, h, target, "tool", token); !strings.Contains(status, "403") {
			t.Errorf("%s: status %q, want 403", target, status)
		}
		if want := "host=" + target + " detail=forbidden_address"; !strings.Contains(logs.String(), want) {
			t.Errorf("log missing %q:\n%s", want, logs.String())
		}
	}

	h.UpstreamProxy = ""
	h.DirectDial = func(string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: ErrForbiddenAddress}
	}
	if status := handleRequest(t, h, "localhost.example.internal:5432", "tool", token); !strings.Contains(status, "403") {
		t.Errorf("resolved-to-loopback: status %q, want 403", status)
	}
	if want := "host=localhost.example.internal:5432 detail=forbidden_address"; !strings.Contains(logs.String(), want) {
		t.Errorf("log missing %q:\n%s", want, logs.String())
	}
}

func TestGuardedDial_RefusesLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, addr := range []string{ln.Addr().String(), "localhost:" + port} {
		if _, err := GuardedDial(addr); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("GuardedDial(%s) err = %v, want ErrForbiddenAddress", addr, err)
		}
	}
}

func TestForbiddenIP(t *testing.T) {
	forbidden := []string{"127.0.0.1", "127.5.5.5", "::1", "0.0.0.0", "0.1.2.3", "::", "169.254.169.254",
		"fe80::1", "224.0.0.251", "ff02::fb", "255.255.255.255", "::ffff:127.0.0.1", "::ffff:169.254.1.1"}
	allowed := []string{"10.0.0.1", "192.168.50.111", "1.1.1.1", "2001:db8::1", "100.64.0.1", "fd00::1"}
	for _, s := range forbidden {
		if !ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("ForbiddenIP(%s) = false, want true", s)
		}
	}
	for _, s := range allowed {
		if ForbiddenIP(net.ParseIP(s)) {
			t.Errorf("ForbiddenIP(%s) = true, want false", s)
		}
	}
}

// The bridge's plain-HTTP hint is logged quoted, so it cannot forge fields.
func TestHandle_RequestHintLoggedQuoted(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://example.com:80"
`, token, "tool", func(_, _ string) (net.Conn, error) { return discardingUpstream(), nil })

	clientConn, serverConn := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); h.Handle(serverConn) }()
	fmt.Fprintf(clientConn, "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n"+
		"X-Pshield-Tool: tool\r\nX-Pshield-Token: %s\r\nX-Pshield-Request: GET /a b=c detail=x\r\n\r\n", token)
	bufio.NewReader(clientConn).ReadString('\n') //nolint:errcheck
	clientConn.Close()
	<-done
	if want := `request="GET /a b=c detail=x"`; !strings.Contains(logs.String(), want) {
		t.Errorf("log missing %q:\n%s", want, logs.String())
	}
}

// A sidecar entry that does not parse fails closed with an ERROR line.
func TestHandle_NetworkSidecar_InvalidRuleFailsClosed(t *testing.T) {
	const token = "tok"
	h, logs := logHandler(t, "network:\n  allow: []\n", token, "tool", nil)
	if err := sandbox.WriteNetworkPolicy(h.TokenDir, token, []string{"ftp://example.com"}); err != nil {
		t.Fatal(err)
	}
	if status := handleRequest(t, h, "example.com:443", "tool", token); !strings.Contains(status, "500") {
		t.Errorf("status %q, want 500", status)
	}
	if !strings.Contains(logs.String(), "ERROR tool=tool run="+runTok+" host=example.com:443 detail=network_rules:") {
		t.Errorf("log:\n%s", logs.String())
	}
}

// The sidecar's file name is the token, a secret: an error reading it is
// logged without the path, so the token never reaches the journal.
func TestHandle_NetworkSidecarErrorLogsNoToken(t *testing.T) {
	const token = "secret-token-4f2a9c"
	h, logs := logHandler(t, "network:\n  allow: []\n", token, "npm", nil)
	// A directory where the sidecar should be: reading it fails.
	if err := os.Mkdir(filepath.Join(h.TokenDir, token+sandbox.NetworkExt), 0o700); err != nil {
		t.Fatal(err)
	}
	if status := handleRequest(t, h, "registry.npmjs.org:443", "npm", token); !strings.Contains(status, "500") {
		t.Errorf("status %q, want 500", status)
	}
	out := logs.String()
	if !strings.Contains(out, "ERROR tool=npm run="+sandbox.LogRunID(token)+" host=registry.npmjs.org:443 detail=network_sidecar:") {
		t.Errorf("log should report network_sidecar:\n%s", out)
	}
	if strings.Contains(out, token) || strings.Contains(out, h.TokenDir) {
		t.Errorf("log carries the token or its path:\n%s", out)
	}
}

// A client that sends no request is cut off after RequestTimeout, so idle
// connections cannot pile up and exhaust the service's descriptors.
func TestHandle_RequestTimeout(t *testing.T) {
	h := testHandler(t, "", "", "npm", nil)
	h.RequestTimeout = 50 * time.Millisecond

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	done := make(chan struct{})
	go func() { defer close(done); h.Handle(serverConn) }()
	fmt.Fprint(clientConn, "CONNECT registry.npmjs.org:443 HTTP/1.1\r\n") // and then nothing

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle still waiting for the request after its timeout")
	}
	if _, err := clientConn.Read(make([]byte, 1)); err == nil {
		t.Error("connection still open after the timeout")
	}
}

// The request deadline is cleared once the CONNECT is read: an established
// tunnel may stay idle for longer than RequestTimeout.
func TestHandle_RequestTimeoutNotAppliedToTunnel(t *testing.T) {
	const token = "tok"
	upstream, upstreamClient := net.Pipe()
	defer upstream.Close()
	h := testHandler(t, "network:\n  allow: [\"tcp://registry.npmjs.org:443\"]\n", token, "npm",
		func(_, _ string) (net.Conn, error) { return upstreamClient, nil })
	h.RequestTimeout = 50 * time.Millisecond

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	go h.Handle(serverConn)
	fmt.Fprintf(clientConn, "CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n"+
		"X-Pshield-Tool: npm\r\nX-Pshield-Token: %s\r\n\r\n", token)
	br := bufio.NewReader(clientConn)
	if status, _ := br.ReadString('\n'); !strings.Contains(status, "200") {
		t.Fatalf("status %q, want 200", status)
	}
	br.ReadString('\n') //nolint:errcheck // the blank line ending the response

	time.Sleep(200 * time.Millisecond)
	go fmt.Fprint(clientConn, "ping")
	upstream.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	buf := make([]byte, 4)
	if _, err := io.ReadFull(upstream, buf); err != nil || string(buf) != "ping" {
		t.Errorf("tunnel after idling: got %q, %v", buf, err)
	}
}

// On invalid_token the tool name is whatever the client sent, so one that
// could forge fields is logged quoted, and a missing one as "-".
func TestHandle_InvalidTokenToolCannotForgeFields(t *testing.T) {
	h, logs := logHandler(t, "", "", "npm", nil)
	handleRequest(t, h, "registry.npmjs.org:443", "npm run=deadbeef host=x:443", "forged")
	handleRequest(t, h, "registry.npmjs.org:443", "npm", "forged")
	handleRequest(t, h, "registry.npmjs.org:443", "", "forged")
	out := logs.String()
	for _, want := range []string{
		`BLOCKED tool="npm run=deadbeef host=x:443" run=` + runForged + ` host=registry.npmjs.org:443 detail=invalid_token`,
		`BLOCKED tool=npm run=` + runForged + ` host=registry.npmjs.org:443 detail=invalid_token`,
		`BLOCKED tool=- run=` + runForged + ` host=registry.npmjs.org:443 detail=invalid_token`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log missing %q:\n%s", want, out)
		}
	}
}

func TestUntrustedTool(t *testing.T) {
	for in, want := range map[string]string{
		"npm":               "npm",
		"jetbrains-idea":    "jetbrains-idea",
		"":                  "-",
		"npm run=deadbeef":  `"npm run=deadbeef"`,
		"a\nALLOWED tool=x": `"a\nALLOWED tool=x"`,
		`"npm"`:             `"\"npm\""`,
		"../npm":            `"../npm"`,
		"-":                 `"-"`,
	} {
		if got := untrustedTool(in); got != want {
			t.Errorf("untrustedTool(%q) = %s, want %s", in, got, want)
		}
	}
}

// A name that matches an allowed glob but is not a valid hostname is refused
// before the upstream dial. Through SOCKS5 this 264-byte name would reach the
// proxy as "bad.test" on port "XY" (22617), outside the allow list.
func TestSec_InvalidHostNeverReachesUpstream(t *testing.T) {
	const token = "tok"
	dialled := false
	h, logs := logHandler(t, `
network:
  allow:
    - "tcp://*.npmjs.org:443"
`, token, "npm", func(_, _ string) (net.Conn, error) {
		dialled = true
		return discardingUpstream(), nil
	})

	host := "bad.testXY" + strings.Repeat("a", 246) + ".npmjs.org"
	if status := handleRequest(t, h, host+":443", "npm", token); !strings.Contains(status, "403") {
		t.Errorf("status = %q, want 403", status)
	}
	if dialled {
		t.Error("the upstream proxy was dialled")
	}
	if want := " detail=invalid_host proto=tcp"; !strings.Contains(logs.String(), want) {
		t.Errorf("log missing %q:\n%s", want, logs.String())
	}
}
