// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/socks5"
	"github.com/zentic-software/pshield/internal/udprelay"
)

// udpEcho starts a UDP server on 127.0.0.1 that echoes every datagram.
func udpEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			c.WriteToUDP(b[:n], from) //nolint:errcheck
		}
	}()
	return c
}

type udpEnv struct {
	h      *Handler
	logs   *strings.Builder
	sock   string
	hostPC chan net.PacketConn // the host-side socket of each association
	done   chan struct{}       // closed when the (single) HandleUDP returns
}

// newUDPEnv serves HandleUDP on a temp udp.sock for tool "probe" with token
// "tok". echo.test resolves to 127.0.0.1, and loopback is not forbidden
// unless keepForbidden is set.
func newUDPEnv(t *testing.T, allow []string, keepForbidden bool) *udpEnv {
	t.Helper()
	policyYAML := "network:\n  allow:\n"
	for _, a := range allow {
		policyYAML += fmt.Sprintf("    - %q\n", a)
	}
	h, logs := logHandler(t, policyYAML, "tok", "probe", nil)
	h.UpstreamProxy = ""
	h.Resolve = func(host string) ([]net.IP, error) {
		if host == "echo.test" {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		}
		return nil, fmt.Errorf("no such host %q", host)
	}
	if !keepForbidden {
		h.IsForbidden = func(net.IP) bool { return false }
	}
	e := &udpEnv{h: h, logs: logs, hostPC: make(chan net.PacketConn, 1), done: make(chan struct{})}
	h.ListenUDP = func() (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err == nil {
			e.hostPC <- pc
		}
		return pc, err
	}

	dir, err := os.MkdirTemp("", "pu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e.sock = filepath.Join(dir, udprelay.SocketName)
	ln, err := net.Listen("unixpacket", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		defer close(e.done)
		if c, err := ln.Accept(); err == nil {
			h.HandleUDP(c)
		}
	}()
	return e
}

// associate dials udp.sock and performs the hello, returning the reply.
func (e *udpEnv) associate(t *testing.T, tool, token string) (net.Conn, string) {
	t.Helper()
	c, err := net.Dial("unixpacket", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	if _, err := c.Write(udprelay.Hello(tool, token)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 128)
	n, err := c.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return c, string(b[:n])
}

func send(t *testing.T, c net.Conn, to socks5.Addr, payload string) {
	t.Helper()
	if _, err := c.Write(socks5.AppendUDPDatagram(nil, to, []byte(payload))); err != nil {
		t.Fatal(err)
	}
}

// recv reads one datagram, or returns ok=false after wait.
func recv(c net.Conn, wait time.Duration) (socks5.Addr, string, bool) {
	c.SetReadDeadline(time.Now().Add(wait)) //nolint:errcheck
	b := make([]byte, udprelay.MaxMessage)
	n, err := c.Read(b)
	if err != nil {
		return socks5.Addr{}, "", false
	}
	a, p, err := socks5.ParseUDPDatagram(b[:n])
	if err != nil {
		return socks5.Addr{}, "", false
	}
	return a, string(p), true
}

func (e *udpEnv) closeAndWait(t *testing.T, c net.Conn) string {
	t.Helper()
	c.Close()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleUDP did not return")
	}
	return e.logs.String()
}

func TestHandleUDP_RoundTrip(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("udp://echo.test:%d", port)}, false)

	c, reply := e.associate(t, "probe", "tok")
	if reply != udprelay.OK {
		t.Fatalf("hello reply = %q", reply)
	}
	dst := socks5.Addr{Host: "echo.test", Port: port, Domain: true}
	for i := 0; i < 3; i++ {
		send(t, c, dst, fmt.Sprintf("ping%d", i))
		from, payload, ok := recv(c, 5*time.Second)
		if !ok || payload != fmt.Sprintf("ping%d", i) {
			t.Fatalf("reply %d = %q, %v", i, payload, ok)
		}
		// Replies name the source the way the client named the destination.
		if from != dst {
			t.Errorf("reply source = %+v, want %+v", from, dst)
		}
	}

	logs := e.closeAndWait(t, c)
	target := fmt.Sprintf("echo.test:%d", port)
	for _, want := range []string{
		fmt.Sprintf(`ALLOWED tool=probe run=`+runTok+` host=%s proto=udp rule="udp://echo.test:%d" route=direct peer=127.0.0.1:%d`, target, port, port),
		fmt.Sprintf("CLOSED tool=probe run="+runTok+" host=%s proto=udp packets_out=3 bytes_out=15 packets_in=3 bytes_in=15 duration=", target),
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %q:\n%s", want, logs)
		}
	}
	if n := strings.Count(logs, "ALLOWED"); n != 1 {
		t.Errorf("ALLOWED logged %d times, want once per destination:\n%s", n, logs)
	}
}

// A destination without a udp:// rule is dropped and logged once; a tcp://
// rule for the same host and port does not allow UDP.
func TestHandleUDP_BlockedLoggedOnce(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("tcp://echo.test:%d", port)}, false)

	c, _ := e.associate(t, "probe", "tok")
	dst := socks5.Addr{Host: "echo.test", Port: port, Domain: true}
	for i := 0; i < 3; i++ {
		send(t, c, dst, "ping")
	}
	if _, _, ok := recv(c, 200*time.Millisecond); ok {
		t.Error("blocked datagram got a reply")
	}
	logs := e.closeAndWait(t, c)
	want := fmt.Sprintf("BLOCKED tool=probe run="+runTok+" host=echo.test:%d detail=not_in_allowlist proto=udp", port)
	if strings.Count(logs, want) != 1 {
		t.Errorf("want exactly one %q:\n%s", want, logs)
	}
	if strings.Contains(logs, "CLOSED") {
		t.Errorf("a blocked destination has no CLOSED line:\n%s", logs)
	}
}

// Only peers the association has sent to may reply; a stranger's datagram
// (here: same IP, another port) is dropped and counted.
func TestHandleUDP_DropsUnsolicitedReplies(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("udp://echo.test:%d", port)}, false)

	c, _ := e.associate(t, "probe", "tok")
	hostPC := <-e.hostPC
	send(t, c, socks5.Addr{Host: "echo.test", Port: port, Domain: true}, "ping")
	if _, _, ok := recv(c, 5*time.Second); !ok {
		t.Fatal("no reply from the echo server")
	}

	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	for i := 0; i < 2; i++ {
		stranger.WriteTo([]byte("inject"), hostPC.LocalAddr()) //nolint:errcheck
	}
	if _, p, ok := recv(c, 300*time.Millisecond); ok {
		t.Errorf("unsolicited datagram %q delivered into the sandbox", p)
	}
	logs := e.closeAndWait(t, c)
	if !strings.Contains(logs, "DROPPED tool=probe run="+runTok+" host=- detail=unsolicited_reply proto=udp packets=2") {
		t.Errorf("log:\n%s", logs)
	}
}

// With an upstream proxy configured, UDP leaves directly only for no_proxy
// targets; anything else is refused rather than routed around the proxy.
func TestHandleUDP_UpstreamNeedsNoProxy(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("udp://*.test:%d", port)}, false)
	e.h.UpstreamProxy = "proxy.corp:1080"
	e.h.NoProxy = ".internal.test"
	e.h.Resolve = func(string) ([]net.IP, error) { return []net.IP{net.IPv4(127, 0, 0, 1)}, nil }

	c, _ := e.associate(t, "probe", "tok")
	send(t, c, socks5.Addr{Host: "echo.test", Port: port, Domain: true}, "x")
	if _, _, ok := recv(c, 200*time.Millisecond); ok {
		t.Error("datagram to a non-no_proxy target was sent")
	}
	send(t, c, socks5.Addr{Host: "dns.internal.test", Port: port, Domain: true}, "y")
	if _, p, ok := recv(c, 5*time.Second); !ok || p != "y" {
		t.Errorf("no_proxy target: %q, %v", p, ok)
	}
	logs := e.closeAndWait(t, c)
	if !strings.Contains(logs, fmt.Sprintf("host=echo.test:%d detail=udp_requires_direct_route", port)) {
		t.Errorf("log:\n%s", logs)
	}
}

func TestHandleUDP_ForbiddenAddress(t *testing.T) {
	e := newUDPEnv(t, []string{"udp://127.0.0.1:53", "udp://echo.test:53"}, true)
	c, _ := e.associate(t, "probe", "tok")
	send(t, c, socks5.Addr{Host: "127.0.0.1", Port: 53}, "x")
	send(t, c, socks5.Addr{Host: "echo.test", Port: 53, Domain: true}, "x") // resolves to 127.0.0.1
	logs := e.closeAndWait(t, c)
	for _, want := range []string{"host=127.0.0.1:53 detail=forbidden_address", "host=echo.test:53 detail=forbidden_address"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %q:\n%s", want, logs)
		}
	}
}

func TestHandleUDP_InvalidToken(t *testing.T) {
	e := newUDPEnv(t, []string{"udp://echo.test:53"}, false)
	_, reply := e.associate(t, "probe", "forged")
	if reply != "ERR invalid_token" {
		t.Errorf("reply = %q", reply)
	}
	<-e.done
	if !strings.Contains(e.logs.String(), "BLOCKED tool=probe run="+runForged+" host=- detail=invalid_token proto=udp") {
		t.Errorf("log:\n%s", e.logs.String())
	}
}

// The hello's tool name is unvalidated on invalid_token, so it is quoted.
func TestHandleUDP_InvalidTokenToolCannotForgeFields(t *testing.T) {
	e := newUDPEnv(t, []string{"udp://echo.test:53"}, false)
	e.associate(t, "probe run=deadbeef host=x:53", "forged")
	<-e.done
	if want := `BLOCKED tool="probe run=deadbeef host=x:53" run=` + runForged + ` host=- detail=invalid_token proto=udp`; !strings.Contains(e.logs.String(), want) {
		t.Errorf("log missing %q:\n%s", want, e.logs.String())
	}
}

func TestHandleUDP_IdleTimeoutEndsAssociation(t *testing.T) {
	e := newUDPEnv(t, []string{"udp://echo.test:53"}, false)
	e.h.UDPIdleTimeout = 100 * time.Millisecond
	c, _ := e.associate(t, "probe", "tok")
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("idle association was not closed")
	}
	if _, _, ok := recv(c, 100*time.Millisecond); ok {
		t.Error("read succeeded on a closed association")
	}
}

func TestUDPAssociationLimit(t *testing.T) {
	h := &Handler{}
	for i := 0; i < MaxUDPAssociations; i++ {
		if !h.acquireUDP("tok") {
			t.Fatalf("association %d refused", i)
		}
	}
	if h.acquireUDP("tok") {
		t.Error("association over the limit accepted")
	}
	if !h.acquireUDP("other") {
		t.Error("the limit is per run")
	}
	h.releaseUDP("tok")
	if !h.acquireUDP("tok") {
		t.Error("released slot not reusable")
	}
}

// Near-maximum datagrams make the round trip one after another, each counted
// in CLOSED (TestTransfer_UDPSustained's 60000-byte burst, without bwrap).
func TestHandleUDP_LargeDatagrams(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("udp://echo.test:%d", port)}, false)
	c, reply := e.associate(t, "probe", "tok")
	if reply != udprelay.OK {
		t.Fatalf("hello reply = %q", reply)
	}
	dst := socks5.Addr{Host: "echo.test", Port: port, Domain: true}
	const n, size = 8, 60000
	for i := 0; i < n; i++ {
		payload := strings.Repeat(string(rune('a'+i)), size)
		send(t, c, dst, payload)
		_, got, ok := recv(c, 5*time.Second)
		if !ok || got != payload {
			t.Fatalf("datagram %d: ok=%v, %d bytes back, want %d", i, ok, len(got), size)
		}
	}
	logs := e.closeAndWait(t, c)
	if want := fmt.Sprintf("packets_out=%d bytes_out=%d packets_in=%d bytes_in=%d", n, n*size, n, n*size); !strings.Contains(logs, want) {
		t.Errorf("log missing %q:\n%s", want, logs)
	}
}

// A datagram that cannot be sent (here over IPv4's 65507-byte payload limit)
// is dropped and logged once; the association keeps working.
func TestHandleUDP_SendErrorLoggedOnceAndSurvived(t *testing.T) {
	echo := udpEcho(t)
	port := echo.LocalAddr().(*net.UDPAddr).Port
	e := newUDPEnv(t, []string{fmt.Sprintf("udp://echo.test:%d", port)}, false)
	c, reply := e.associate(t, "probe", "tok")
	if reply != udprelay.OK {
		t.Fatalf("hello reply = %q", reply)
	}
	dst := socks5.Addr{Host: "echo.test", Port: port, Domain: true}
	tooBig := strings.Repeat("x", 65535)
	send(t, c, dst, tooBig)
	send(t, c, dst, tooBig)
	send(t, c, dst, "after")
	if _, got, ok := recv(c, 5*time.Second); !ok || got != "after" {
		t.Fatalf("datagram after the failed ones: %q, %v", got, ok)
	}
	logs := e.closeAndWait(t, c)
	if n := strings.Count(logs, "ERROR tool=probe"); n != 1 || !strings.Contains(logs, "udp_send: ") || !strings.Contains(logs, "(65535 bytes)") {
		t.Errorf("want one ERROR ... udp_send line, got %d:\n%s", n, logs)
	}
}
