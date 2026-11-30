// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package integration_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zentic-software/pshield/tests/integration/pattern"
)

// Transfer and protocol tests: volume, concurrency, and protocol variety
// through the real chain. The mock upstream echoes on port 7 (mockEchoPort),
// echoes POST bodies at http://<any>/echo on port 80, and terminates TLS on
// port 8443 (mockTLSPort).

// waitLogCount polls the log until substr appears at least n times.
func (e *env) waitLogCount(t *testing.T, substr string, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, _ := os.ReadFile(e.logFile)
		got := strings.Count(string(data), substr)
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("log has %d of %q, want >= %d", got, substr, n)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func echoTarget() string { return fmt.Sprintf("echo.example.com:%d", mockEchoPort) }

func echoPolicy() string {
	return policyYAML(netPolicy{Allow: []string{
		fmt.Sprintf("tcp://echo.example.com:[80,%d]", mockEchoPort),
		fmt.Sprintf("tcp://tls.example.com:%d", mockTLSPort),
	}}, "")
}

// 64 MiB each way through one tunnel, over HTTP CONNECT and SOCKS5: every
// byte arrives (digest match), the half-close reaches the far end while the
// echo is still flowing back, and CLOSED reports the exact byte counts.
func TestTransfer_BulkEcho(t *testing.T) {
	e := newEnv(t, "probe", echoPolicy(), systemConfig{})
	const mib = 64
	for _, via := range []string{"http", "socks"} {
		if out, err := e.runProbe(t, runOpts{}, "bulk", via, echoTarget(), strconv.Itoa(mib)); err != nil {
			t.Fatalf("bulk via %s: %v\n%s", via, err, out)
		}
	}
	n := mib << 20
	e.waitLogCount(t, fmt.Sprintf("host=%s proto=tcp bytes_out=%d bytes_in=%d", echoTarget(), n, n), 2)
}

// A 16 MiB chunked plain-HTTP POST: the bridge streams the body through the
// CONNECT tunnel to the origin and the 16 MiB response back.
func TestTransfer_PlainHTTPEcho(t *testing.T) {
	e := newEnv(t, "probe", echoPolicy(), systemConfig{})
	if out, err := e.runProbe(t, runOpts{}, "http-echo", "http://echo.example.com/echo", "16"); err != nil {
		t.Fatalf("http-echo: %v\n%s", err, out)
	}
	e.waitLog(t, `host=echo.example.com:80 request="POST /echo" proto=tcp`)
}

// 50 concurrent tunnels per route through one bridge, each 1 MiB both ways:
// all complete intact and each is logged and closed.
func TestTransfer_ParallelTunnels(t *testing.T) {
	e := newEnv(t, "probe", echoPolicy(), systemConfig{})
	const conns = 50
	for _, via := range []string{"http", "socks"} {
		if out, err := e.runProbe(t, runOpts{}, "parallel", via, echoTarget(), strconv.Itoa(conns), "1024"); err != nil {
			t.Fatalf("parallel via %s: %v\n%s", via, err, out)
		}
	}
	e.waitLogCount(t, "CLOSED tool=probe", 2*conns)
	e.waitLogCount(t, fmt.Sprintf("host=%s proto=tcp bytes_out=%d bytes_in=%d", echoTarget(), 1<<20, 1<<20), 2*conns)
}

// `pshield-bridge connect` (ssh's ProxyCommand) moving 32 MiB each way over
// stdin/stdout: the stdin EOF is passed on as a half-close and the rest of
// the echo still arrives, byte for byte.
func TestTransfer_ConnectStdio(t *testing.T) {
	policy := fmt.Sprintf(`entrypoint: [pshield-bridge, connect]
filesystem:
  ro:
    - %s
network:
  allow:
    - "tcp://echo.example.com:%d"
environment:
  allow:
    - PATH
`, buildDir, mockEchoPort)
	e := newEnv(t, "sshlike", policy, systemConfig{})

	const n = 32 << 20
	cmd := exec.Command(wrapBin, "--config-dir", e.configDir, "--bridge-binary", bridgeBin,
		"run", "sshlike", "echo.example.com", strconv.Itoa(mockEchoPort))
	cmd.Env = append(os.Environ(), helperEnv+"=1", "XDG_RUNTIME_DIR="+e.xdgDir, "PATH="+buildDir+":"+os.Getenv("PATH"))
	cmd.Stdin = pattern.New(3, n)
	h := sha256.New()
	cmd.Stdout = h
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	if got, want := hex.EncodeToString(h.Sum(nil)), pattern.SHA256(3, n); got != want {
		t.Errorf("stdout digest %s, want %s\nstderr:\n%s", got, want, stderr.String())
	}
	e.waitLog(t, fmt.Sprintf("host=%s proto=tcp bytes_out=%d bytes_in=%d", echoTarget(), n, n))
}

// QUIC-like UDP: thousands of 1200-byte datagrams, then a few near the
// maximum size, each through one association. Content is checked, loss
// stays negligible, and each association decides its destination once
// (stable peer), with a CLOSED summary.
func TestTransfer_UDPSustained(t *testing.T) {
	ip := hostIPv4(t)
	port := startUDPEcho(t, ip)
	requireHostUDP(t, ip, port, 60000)
	target := fmt.Sprintf("%s:%d", ip, port)
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"udp://" + target}}, ""), systemConfig{NoProxy: ip.String()})

	for _, run := range [][]string{
		{"udp-burst", target, "3000", "1200", "1"},
		{"udp-burst", target, "8", "60000", "0"},
	} {
		if out, err := e.runProbe(t, runOpts{}, run...); err != nil {
			// The association's CLOSED line (packets_out/packets_in) comes
			// shortly after the probe exits and shows which way was lost.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if data, _ := os.ReadFile(e.logFile); strings.Count(string(data), "CLOSED tool=probe") >= 2 {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			log, _ := os.ReadFile(e.logFile)
			t.Fatalf("%v: %v\n%s\npshield-service log:\n%s", run, err, out, log)
		}
	}
	e.waitLogCount(t, "CLOSED tool=probe", 2)
	data, _ := os.ReadFile(e.logFile)
	if got := strings.Count(string(data), "ALLOWED tool=probe"); got != 2 {
		t.Errorf("ALLOWED logged %d times, want once per association (2):\n%s", got, data)
	}
}

// Connections that bypass the proxy fail immediately with ENETUNREACH, for
// UDP (so QUIC clients fall back to TCP at once) and TCP alike, and never
// reach pshield-service.
func TestNetwork_DirectEgressFailsFast(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{}, ""), systemConfig{})
	for _, proto := range []string{"udp", "tcp"} {
		if out, err := e.runProbe(t, runOpts{}, "direct", proto, "192.0.2.1:443"); err != nil {
			t.Fatalf("direct %s: %v\n%s", proto, err, out)
		}
	}
	e.logAbsent(t, "192.0.2.1")
}

// A real TLS handshake through both tunnel types: the certificate verifies
// for the original hostname, and the server sees that hostname as SNI and
// the client's preferred ALPN protocol (h2). pshield never touches TLS.
func TestNetwork_TLSPassthrough(t *testing.T) {
	e := newEnv(t, "probe", echoPolicy(), systemConfig{})
	target := fmt.Sprintf("tls.example.com:%d", mockTLSPort)
	for _, via := range []string{"http", "socks"} {
		out, err := e.runProbe(t, runOpts{}, "tls", via, target, mockCAPath)
		if err != nil {
			t.Fatalf("tls via %s: %v\n%s", via, err, out)
		}
		if !strings.Contains(out, "client_alpn=h2 server_said=sni=tls.example.com alpn=h2") {
			t.Errorf("tls via %s: unexpected handshake result:\n%s", via, out)
		}
	}
	e.waitLogCount(t, "host="+target+" proto=tcp", 2)
}
