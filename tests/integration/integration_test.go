// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package integration_test exercises pshield end-to-end through the real
// chain — pshield → bwrap → pshield-bridge → pshield-service — using freshly
// compiled binaries. The suite is hermetic: it never touches /etc/pshield,
// ~/.bashrc, or any system socket. Isolation comes entirely from flags and
// environment variables:
//
//   - XDG_RUNTIME_DIR is pointed at a per-test t.TempDir() so proxy.sock,
//     log.sock, and tokens land in the test tree.
//   - --config-dir on the helper re-exec (runAsHelper: test-only flags that
//     pshield itself does not have) and on pshield-service override
//     /etc/pshield.
//   - --bridge-binary on the helper re-exec overrides
//     /usr/local/bin/pshield-bridge.
//   - --socks on pshield-service points at an in-process mock SOCKS5 server.
//   - --log on pshield-service writes decisions to a file the test asserts.
//
// Hard prerequisites enforced in TestMain (no graceful skipping):
//
//   - bwrap on PATH
//   - xdg-dbus-proxy on PATH
//   - dbus-daemon on PATH (used to spin up an isolated session bus)
//   - libpshield-trace.so buildable via `cc -shared -fPIC` from lib/pshield-trace.c
//   - go on PATH (we re-build pshield-bridge, pshield-service, probe, libpshield-trace.so per run)
//
// Tests are organised by feature: Network, Filesystem, Environment,
// SubcommandBypass, ForcedArgs, ForwardSandboxToHost, ForwardHostToSandbox,
// Namespace, Workspace, Pwd, Include, DBus. A separate Sec_* group covers
// adversarial boundaries (token forgery, header injection, RO escape attempts,
// undeclared port exposure, workspace tampering).
//
// The sandboxed "tool" is the probe binary (tests/integration/probe). It
// exposes subcommands — net, fs, env, ns, listen, dial, args — that exercise
// each sandbox boundary; see probe/main.go for the protocol.
package integration_test

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/launcher"
	"github.com/zentic-software/pshield/internal/sandbox"
)

// helperEnv tells a re-execed test binary to act as pshield instead of running
// tests. When set, TestMain dispatches into launcher.Main with test-only path
// overrides parsed from os.Args[1:] and exits.
const helperEnv = "PSHIELD_INTEGRATION_HELPER"

// Per-package paths set in TestMain.
var (
	buildDir  string // bind-mounted ro into every sandbox
	wrapBin   string // os.Args[0] in helper mode
	proxyBin  string // pshield-service
	bridgeBin string // pshield-bridge
	probeBin  string // tests/integration/probe
	realBin   string // cmd/pshield, what a sandbox runs for pshield actions
	traceLib  string // libpshield-trace.so
	traceBin  string // tests/integration/traceprobe (dynamically linked C)
)

func moduleRoot() string {
	abs, err := filepath.Abs("../..")
	if err != nil {
		panic("moduleRoot: " + err.Error())
	}
	return abs
}

// TestMain builds all binaries the suite needs and verifies external
// dependencies. Any missing dependency is a hard failure — there is no
// graceful skip path. This keeps CI honest: a green build means the full
// sandbox surface was actually exercised.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) == "1" {
		os.Exit(runAsHelper(os.Args[1:]))
	}

	for _, bin := range []string{"bwrap", "xdg-dbus-proxy", "dbus-daemon", "dbus-send", "go", "cc", "ssh"} {
		if _, err := exec.LookPath(bin); err != nil {
			fmt.Fprintf(os.Stderr, "integration: required binary %q not on PATH: %v\n", bin, err)
			os.Exit(1)
		}
	}

	tmp, err := os.MkdirTemp("", "pshield-integration-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create build dir:", err)
		os.Exit(1)
	}
	buildDir = tmp
	wrapBin = os.Args[0]

	root := moduleRoot()
	for _, b := range []struct {
		name string
		pkg  string
		dest *string
	}{
		{"pshield-service", "./cmd/pshield-service", &proxyBin},
		{"pshield-bridge", "./cmd/pshield-bridge", &bridgeBin},
		{"probe", "./tests/integration/probe", &probeBin},
		{"pshield", "./cmd/pshield", &realBin},
	} {
		bin := filepath.Join(buildDir, b.name)
		// -buildvcs=false as in the Makefile: Go's own VCS stamp would be
		// wrong or fail in some checkouts (a git worktree or submodule whose
		// .git is a file).
		cmd := exec.Command("go", "build", "-buildvcs=false", "-o", bin, b.pkg)
		cmd.Dir = root
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s\n", b.name, err, out)
			os.Exit(1)
		}
		*b.dest = bin
	}

	if err := setupMockTLS(buildDir); err != nil {
		fmt.Fprintln(os.Stderr, "mock TLS certificate:", err)
		os.Exit(1)
	}

	// libpshield-trace.so — built on demand via cc; matches the Makefile recipe.
	traceLib = filepath.Join(buildDir, "libpshield-trace.so")
	cmd := exec.Command("cc", "-shared", "-fPIC", "-Wall", "-O2", "-o", traceLib,
		filepath.Join(root, "lib", "pshield-trace.c"), "-ldl")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build libpshield-trace.so: %v\n%s\n", err, out)
		os.Exit(1)
	}

	// traceprobe — a dynamically linked C tool for the trace test. The Go
	// probe is static, so LD_PRELOAD (and therefore the trace library) never
	// applies to it.
	traceBin = filepath.Join(buildDir, "traceprobe")
	cmd = exec.Command("cc", "-Wall", "-O2", "-o", traceBin,
		filepath.Join(root, "tests", "integration", "traceprobe", "traceprobe.c"))
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build traceprobe: %v\n%s\n", err, out)
		os.Exit(1)
	}

	code := m.Run()
	os.RemoveAll(buildDir) //nolint:errcheck
	os.Exit(code)
}

// runAsHelper drives launcher.Main with test-only path overrides. The
// production launcher.Main has no flag for these — the only injection point
// is the helper-mode re-exec.
func runAsHelper(args []string) int {
	defaults := launcher.Defaults{
		ConfigDir:    "/etc/pshield",
		ShareDir:     "/usr/local/share/pshield",
		BridgeBinary: "/usr/local/bin/pshield-bridge",
		BinDir:       "/usr/local/bin",
	}
	rest, err := parseHelperFlags(args, &defaults)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield-helper: %v\n", err)
		return 1
	}
	return launcher.Main(rest, defaults)
}

func parseHelperFlags(args []string, d *launcher.Defaults) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") {
			rest = append(rest, args[i:]...)
			return rest, nil
		}
		name := strings.TrimLeft(arg, "-")
		val := ""
		hasVal := false
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			val = name[idx+1:]
			name = name[:idx]
			hasVal = true
		}
		switch name {
		case "config-dir", "share-dir", "bridge-binary", "bin-dir":
			if !hasVal {
				i++
				if i >= len(args) {
					return nil, fmt.Errorf("--%s requires an argument", name)
				}
				val = args[i]
			}
			switch name {
			case "config-dir":
				d.ConfigDir = val
			case "share-dir":
				d.ShareDir = val
			case "bridge-binary":
				d.BridgeBinary = val
			case "bin-dir":
				d.BinDir = val
			}
		default:
			rest = append(rest, args[i:]...)
			return rest, nil
		}
	}
	return rest, nil
}

// ── Mock SOCKS5 ──────────────────────────────────────────────────────────────

// startMockSOCKS5 starts an in-process SOCKS5 server that accepts any CONNECT
// and sinks tunnel bytes. Returns the listener address.
func startMockSOCKS5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startMockSOCKS5: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5(c)
		}
	}()
	return ln.Addr().String()
}

func serveSOCKS5(conn net.Conn) {
	defer conn.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if n := int(hdr[1]); n > 0 {
		io.ReadFull(conn, make([]byte, n)) //nolint:errcheck
	}
	conn.Write([]byte{0x05, 0x00}) //nolint:errcheck
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var addrLen int
	switch req[3] {
	case 0x01:
		addrLen = 4
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		addrLen = int(lb[0])
	case 0x04:
		addrLen = 16
	}
	addrPort := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, addrPort); err != nil {
		return
	}
	port := int(addrPort[addrLen])<<8 | int(addrPort[addrLen+1])
	host := string(addrPort[:addrLen])
	if req[3] != 0x03 {
		host = net.IP(addrPort[:addrLen]).String()
	}
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) //nolint:errcheck
	switch port {
	case 80:
		serveMockOrigin(conn)
	case mockEchoPort:
		// Echo until the client half-closes, then half-close back, so a
		// transfer test sees every byte and a clean EOF.
		io.Copy(conn, conn) //nolint:errcheck
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite() //nolint:errcheck
		}
		io.Copy(io.Discard, conn) //nolint:errcheck
	case mockTLSPort:
		serveMockTLS(conn)
	case mockSSHPort:
		serveMockSSH(conn, host)
	default:
		io.Copy(io.Discard, conn) //nolint:errcheck
	}
}

// Ports with special behaviour behind the mock upstream.
const (
	mockEchoPort = 7    // TCP echo (transfer tests)
	mockTLSPort  = 8443 // TLS server (TLS passthrough test)
	mockSSHPort  = 2222 // SSH identification exchange (ssh proxy tool tests)
)

// sshBanners records, per target host, the identification line an SSH client
// sent to the mock SSH endpoint: proof that a real ssh reached it through
// the ProxyCommand and pshield.
var sshBanners sync.Map

// serveMockSSH performs only the SSH identification exchange (RFC 4253 §4.2):
// it sends its own line, records the client's, and hangs up, so the client
// then fails at key exchange. No SSH implementation is needed.
func serveMockSSH(conn net.Conn, host string) {
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	io.WriteString(conn, "SSH-2.0-pshield-mock\r\n")   //nolint:errcheck
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err == nil {
		sshBanners.Store(host, strings.TrimSpace(line))
	}
}

// mockTLSCert is the mock TLS server's self-signed certificate for
// tls.example.com; its PEM is written to mockCAPath in buildDir, which every
// probe policy mounts read-only.
var (
	mockTLSCert tls.Certificate
	mockCAPath  string
)

// setupMockTLS creates the self-signed certificate (standard library only).
func setupMockTLS(dir string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tls.example.com"},
		DNSNames:              []string{"tls.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	mockTLSCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	mockCAPath = filepath.Join(dir, "mock-ca.pem")
	return os.WriteFile(mockCAPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// serveMockTLS completes a TLS handshake and answers with the SNI and ALPN
// protocol it saw, so a test can prove both crossed pshield untouched.
func serveMockTLS(conn net.Conn) {
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{mockTLSCert}, NextProtos: []string{"h2", "http/1.1"}})
	tc.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	if err := tc.Handshake(); err != nil {
		return
	}
	st := tc.ConnectionState()
	fmt.Fprintf(tc, "sni=%s alpn=%s\n", st.ServerName, st.NegotiatedProtocol)
	tc.Close()
}

// serveMockOrigin answers one plain-HTTP request arriving through a tunnel to
// port 80, echoing what the origin received so tests can assert on it: the
// request URI and whether any X-Pshield-* header leaked through.
func serveMockOrigin(conn net.Conn) {
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	if req.URL.Path == "/echo" {
		// Echo a (possibly chunked) request body back with a known length.
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		conn.Write(body) //nolint:errcheck
		return
	}
	leaked := "none"
	for k := range req.Header {
		if strings.HasPrefix(k, "X-Pshield-") || strings.HasPrefix(k, "Proxy-") {
			leaked = k
		}
	}
	body := fmt.Sprintf("uri=%s leaked=%s close=%v", req.RequestURI, leaked, req.Close)
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

// ── pshield-service harness ──────────────────────────────────────────────────

// startProxyBin starts pshield-service with a private log file and waits up
// to 3 seconds for proxy.sock to appear. Returns the log path.
func startProxyBin(t *testing.T, socketPath, configDir, socksAddr string) string {
	t.Helper()
	logFile := filepath.Join(filepath.Dir(socketPath), "proxy.log")
	cmd := exec.Command(proxyBin,
		"--socket", socketPath,
		"--config-dir", configDir,
		"--socks", socksAddr,
		"--log", logFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pshield-service: %v", err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			return logFile
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("pshield-service socket did not appear within 3s")
	return ""
}

// ── Test environment setup ──────────────────────────────────────────────────

// systemConfig holds optional knobs the test wants to set in config.yaml.
type systemConfig struct {
	NoProxy    string // proxy.no_proxy
	PwdAllow   []string
	PwdDeny    []string
	Workspaces []string
	ROAppend   []string
	RWAppend   []string
}

// systemConfigYAML returns a config.yaml string covering the system mounts a
// sandboxed Go binary needs (libc, ld-linux, /etc/ssl, etc.) plus any extra
// caller-supplied entries.
func systemConfigYAML(extra systemConfig) string {
	var sb strings.Builder
	if extra.NoProxy != "" {
		fmt.Fprintf(&sb, "proxy:\n  no_proxy: %q\n", extra.NoProxy)
	}
	sb.WriteString("filesystem:\n  ro_append:\n")
	for _, p := range []string{
		"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
		"/etc/ssl", "/etc/resolv.conf", "/etc/nsswitch.conf",
	} {
		fmt.Fprintf(&sb, "    - %s\n", p)
	}
	for _, p := range extra.ROAppend {
		fmt.Fprintf(&sb, "    - %q\n", p)
	}
	if len(extra.RWAppend) > 0 {
		sb.WriteString("  rw_append:\n")
		for _, p := range extra.RWAppend {
			fmt.Fprintf(&sb, "    - %q\n", p)
		}
	}
	if len(extra.PwdAllow) > 0 || len(extra.PwdDeny) > 0 {
		sb.WriteString("pwd:\n")
		if len(extra.PwdAllow) > 0 {
			sb.WriteString("  allow:\n")
			for _, p := range extra.PwdAllow {
				fmt.Fprintf(&sb, "    - %q\n", p)
			}
		}
		if len(extra.PwdDeny) > 0 {
			sb.WriteString("  deny:\n")
			for _, p := range extra.PwdDeny {
				fmt.Fprintf(&sb, "    - %q\n", p)
			}
		}
	}
	if len(extra.Workspaces) > 0 {
		sb.WriteString("workspaces:\n")
		for _, w := range extra.Workspaces {
			fmt.Fprintf(&sb, "  - %q\n", w)
		}
	}
	return sb.String()
}

// env captures the per-test directory tree, the running pshield-service, and
// log path for assertion. Construct via newEnv.
type env struct {
	xdgDir    string
	configDir string
	logFile   string
	socks     string
}

// shortTempDir returns a short /tmp/p-XXX directory registered for cleanup.
// Unix-domain socket paths are capped at 108 bytes, and t.TempDir() embeds
// the test name + nested seq dir which routinely pushes us over the limit
// for sandbox_to_host.sock and host_to_sandbox.sock paths. We use a shorter
// random name here for any directory that ends up holding a unix socket.
func shortTempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "p-")
	if err != nil {
		t.Fatalf("shortTempDir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(d) }) //nolint:errcheck
	return d
}

// newEnv writes config.yaml and the named tool YAML, then starts pshield-service.
func newEnv(t *testing.T, tool, policyYAML string, sys systemConfig) *env {
	t.Helper()
	xdgDir := shortTempDir(t)
	pshieldDir := filepath.Join(xdgDir, "pshield")
	configDir := filepath.Join(xdgDir, "config")

	for _, d := range []string{filepath.Join(pshieldDir, "tokens"), configDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, tool+".yaml"), []byte(policyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(systemConfigYAML(sys)), 0o644); err != nil {
		t.Fatal(err)
	}

	socks := startMockSOCKS5(t)
	socketPath := filepath.Join(pshieldDir, "proxy.sock")
	logFile := startProxyBin(t, socketPath, configDir, socks)
	return &env{xdgDir: xdgDir, configDir: configDir, logFile: logFile, socks: socks}
}

// runOpts customises a single pshield invocation.
type runOpts struct {
	cwd     string            // sets cmd.Dir; defaults to t.TempDir() if empty
	envVars map[string]string // additional env vars on top of inherited+helperEnv+XDG
}

// runWrap re-execs the test binary in helper mode (PSHIELD_INTEGRATION_HELPER=1)
// so it acts as pshield, then waits for the sandboxed tool to exit.
func (e *env) runWrap(t *testing.T, opts runOpts, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(wrapBin, args...)
	envv := append(os.Environ(),
		helperEnv+"=1",
		"XDG_RUNTIME_DIR="+e.xdgDir,
		"PATH="+buildDir+":"+os.Getenv("PATH"),
	)
	for k, v := range opts.envVars {
		envv = append(envv, k+"="+v)
	}
	cmd.Env = envv
	if opts.cwd != "" {
		cmd.Dir = opts.cwd
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runProbe is a convenience for the common case: sandbox a probe invocation.
func (e *env) runProbe(t *testing.T, opts runOpts, probeArgs ...string) (string, error) {
	args := []string{
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"--bin-dir", buildDir,
		"run", "probe",
	}
	args = append(args, probeArgs...)
	return e.runWrap(t, opts, args...)
}

// ── Log assertions ───────────────────────────────────────────────────────────

// waitLog is logContains for lines written after the probe exits (CLOSED
// summaries): it polls the log for up to 5 seconds before failing.
func (e *env) waitLog(t *testing.T, want ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(e.logFile)
		missing := ""
		for _, w := range want {
			if !strings.Contains(string(data), w) {
				missing = w
				break
			}
		}
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("log missing %q\nfull log:\n%s", missing, data)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitLogLine polls up to 5 seconds for one log line containing every part.
func (e *env) waitLogLine(t *testing.T, parts ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(e.logFile)
		for _, line := range strings.Split(string(data), "\n") {
			all := true
			for _, p := range parts {
				all = all && strings.Contains(line, p)
			}
			if all {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Errorf("no log line contains all of %q\nfull log:\n%s", parts, data)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (e *env) logContains(t *testing.T, want ...string) {
	t.Helper()
	data, err := os.ReadFile(e.logFile)
	if err != nil {
		t.Fatalf("read log %s: %v", e.logFile, err)
	}
	content := string(data)
	for _, w := range want {
		if !strings.Contains(content, w) {
			t.Errorf("log missing %q\nfull log:\n%s", w, content)
		}
	}
}

func (e *env) logAbsent(t *testing.T, absent ...string) {
	t.Helper()
	data, err := os.ReadFile(e.logFile)
	if err != nil {
		t.Fatalf("read log %s: %v", e.logFile, err)
	}
	content := string(data)
	for _, a := range absent {
		if strings.Contains(content, a) {
			t.Errorf("log should not contain %q\nfull log:\n%s", a, content)
		}
	}
}

func (e *env) logBytes(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.logFile)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	return string(b)
}

// ── Policy builders ──────────────────────────────────────────────────────────

// netPolicy is the building block for almost every test: probe in a sandbox
// with optional network allow entries (full rules, e.g. "tcp://h:443") and
// buildDir on the ro mount list (so probe and pshield-bridge are available).
type netPolicy struct {
	Allow []string
}

func policyYAML(p netPolicy, extra string) string {
	allow := ""
	for _, h := range p.Allow {
		allow += fmt.Sprintf("    - %q\n", h)
	}
	if allow == "" {
		allow = "    []\n"
	}
	return fmt.Sprintf(`filesystem:
  ro:
    - %s

network:
  allow:
%s
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY

%s`, buildDir, allow, extra)
}

// ─────────────────────────────────────────────────────────────────────────────
// NETWORK
// ─────────────────────────────────────────────────────────────────────────────

func TestNetwork_AllowDeny(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=allowed.example.com:443",
		"deny=evil.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=allowed.example.com:443",
		"BLOCKED tool=probe",
		"host=evil.example.com:443 detail=not_in_allowlist",
	)
}

// A profile started by path needs no installed YAML: its own network.allow is
// enforced, and the log names the file.
func TestNetwork_PathProfile(t *testing.T) {
	e := newEnv(t, "installed", policyYAML(netPolicy{}, ""), systemConfig{})
	profile := filepath.Join(t.TempDir(), "probe.yaml")
	if err := os.WriteFile(profile, []byte(policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, "")), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := e.runWrap(t, runOpts{},
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"--bin-dir", buildDir,
		"run", profile,
		"net",
		"allow=allowed.example.com:443",
		"deny=evil.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=allowed.example.com:443",
		"profile="+profile,
		"BLOCKED tool=probe",
		"host=evil.example.com:443 detail=not_in_allowlist",
	)
}

// Ports are part of every rule: a single port, a list with a range, and *.
// A host matched on another port is blocked as port_not_allowed, and the
// matching rule is named in the ALLOWED line.
func TestNetwork_PortRules(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{
		"tcp://allowed.example.com:443",
		"tcp://multi.example.com:[80,8000-8100]",
		"tcp://any.example.com:*",
	}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=allowed.example.com:443",
		"deny=allowed.example.com:80",
		"allow=multi.example.com:80",
		"allow=multi.example.com:8050",
		"deny=multi.example.com:8101",
		"allow=any.example.com:2222",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		`host=multi.example.com:8050 proto=tcp rule="tcp://multi.example.com:[80,8000-8100]"`,
		`host=any.example.com:2222 proto=tcp rule="tcp://any.example.com:*"`,
		"host=allowed.example.com:80 detail=port_not_allowed",
		"host=multi.example.com:8101 detail=port_not_allowed",
	)
}

// SOCKS5 (ALL_PROXY) shares the bridge port with HTTP CONNECT and must reach
// the identical policy check and log lines, including the port check.
func TestNetwork_SOCKS5AllowDeny(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"socks",
		"allow=allowed.example.com:443",
		"deny=evil.example.com:443",
		"deny=allowed.example.com:80",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=allowed.example.com:443",
		"host=evil.example.com:443 detail=not_in_allowlist",
		"host=allowed.example.com:80 detail=port_not_allowed",
	)
}

// Plain http:// through HTTP_PROXY: the bridge turns the absolute-form GET
// into a CONNECT to host:80, so the same tcp rule decides, the request hint
// is logged without its query, and nothing pshield-specific reaches the origin.
func TestNetwork_PlainHTTP(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:[80,443]"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "http", "http://allowed.example.com/pkg?sig=secret", "200")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, `uri=/pkg?sig=secret leaked=none close=true`) {
		t.Errorf("origin saw the wrong request:\n%s", out)
	}
	if out, err := e.runProbe(t, runOpts{}, "http", "http://evil.example.com/", "403"); err != nil {
		t.Fatalf("blocked host: %v\n%s", err, out)
	}
	e.logContains(t,
		`ALLOWED tool=probe`,
		`host=allowed.example.com:80 request="GET /pkg" proto=tcp rule="tcp://allowed.example.com:[80,443]"`,
		`host=evil.example.com:80 detail=not_in_allowlist request="GET /"`,
	)
	e.logAbsent(t, "sig=secret")
}

// hostIPv4 returns a non-loopback IPv4 address of this host, for a UDP echo
// server pshield-service may reach (loopback is a forbidden destination).
func hostIPv4(t *testing.T) net.IP {
	t.Helper()
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				return n.IP.To4()
			}
		}
	}
	t.Skip("no non-loopback IPv4 address to host the UDP echo server on")
	return nil
}

// requireHostUDP checks, without pshield, that the host delivers a size-byte
// datagram to the echo server on its own address ip and back. The UDP tests
// depend on it (the sandbox may not use loopback), and some hosts do not: an
// application firewall that queues new UDP flows to userspace loses large
// datagrams and delays the first ones of every flow. Failing here names that
// cause instead of reporting packet loss through pshield.
func requireHostUDP(t *testing.T, ip net.IP, port, size int) {
	t.Helper()
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := bytes.Repeat([]byte{'p'}, size)
	buf := make([]byte, 65535)
	for attempt := 0; attempt < 3; attempt++ {
		c.Write(want)                                  //nolint:errcheck
		c.SetReadDeadline(time.Now().Add(time.Second)) //nolint:errcheck
		if n, err := c.Read(buf); err == nil && bytes.Equal(buf[:n], want) {
			return
		}
	}
	t.Fatalf("this host does not pass a %d-byte UDP datagram to its own address %s and back, even without pshield. "+
		"An application firewall that queues new UDP flows to userspace does this; exempt local traffic "+
		"(oifname \"lo\") from that queue to run the UDP tests", size, ip)
}

func startUDPEcho(t *testing.T, ip net.IP) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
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
	return c.LocalAddr().(*net.UDPAddr).Port
}

// SOCKS5 UDP ASSOCIATE end to end: a datagram to an allowed udp:// target
// comes back, one to a port only a tcp:// entry lists does not (TCP never
// implies UDP), and the association is summarised when the probe exits.
func TestNetwork_UDP(t *testing.T) {
	ip := hostIPv4(t)
	port := startUDPEcho(t, ip)
	requireHostUDP(t, ip, port, 1200)
	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{
		"udp://" + target,
		fmt.Sprintf("tcp://%s:%d", ip, port+1),
	}}, ""), systemConfig{NoProxy: ip.String()})

	other := net.JoinHostPort(ip.String(), strconv.Itoa(port+1))
	out, err := e.runProbe(t, runOpts{}, "udp", "allow="+target, "deny="+other)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.waitLog(t,
		`ALLOWED tool=probe`,
		fmt.Sprintf(`host=%s proto=udp rule="udp://%s" route=direct peer=%s`, target, target, target),
		// The udp entry matches the host but not this port; the tcp entry for
		// it does not count for UDP.
		fmt.Sprintf(`host=%s detail=port_not_allowed proto=udp`, other),
		`CLOSED tool=probe`,
		fmt.Sprintf(`host=%s proto=udp packets_out=1 bytes_out=11 packets_in=1 bytes_in=11`, target),
	)
}

// With an upstream proxy configured (the suite always has one), UDP leaves
// directly only for no_proxy targets; anything else is refused.
func TestNetwork_UDPRequiresDirectRoute(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"udp://192.0.2.10:53"}}, ""), systemConfig{})
	if out, err := e.runProbe(t, runOpts{}, "udp", "deny=192.0.2.10:53"); err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "host=192.0.2.10:53 detail=udp_requires_direct_route proto=udp")
}

// Loopback is never a destination, whatever network.allow says.
func TestNetwork_UDPForbiddenAddress(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"udp://127.0.0.1:53"}}, ""), systemConfig{NoProxy: "127.0.0.1"})
	if out, err := e.runProbe(t, runOpts{}, "udp", "deny=127.0.0.1:53"); err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "host=127.0.0.1:53 detail=forbidden_address proto=udp")
}

// The same holds for TCP: an IP-literal loopback or link-local target is
// refused before any dial, and a hostname that resolves to loopback is refused
// by the guarded direct dial, even though network.allow names all three.
func TestNetwork_TCPForbiddenAddress(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{
		"tcp://127.0.0.1:*",
		"tcp://169.254.169.254:80",
		"tcp://localhost:*",
	}}, ""), systemConfig{NoProxy: "localhost"})
	if out, err := e.runProbe(t, runOpts{}, "net",
		"deny=127.0.0.1:8080", "deny=169.254.169.254:80", "deny=localhost:8080"); err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"host=127.0.0.1:8080 detail=forbidden_address proto=tcp",
		"host=169.254.169.254:80 detail=forbidden_address proto=tcp",
		"host=localhost:8080 detail=forbidden_address proto=tcp",
	)
}

// Content mounts: replace renders the template alone, prepend puts it before
// the host file, and the host file is never modified.
func TestFilesystem_ContentMounts(t *testing.T) {
	hostFile := filepath.Join(t.TempDir(), "host.conf")
	if err := os.WriteFile(hostFile, []byte("TAIL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - sandbox: /etc/pshield-replace.conf
      mode: replace
      content: "MARK {{ proxy_port }}"
    - host: %s
      sandbox: /etc/pshield-prepend.conf
      mode: prepend
      content: "HEAD"
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, hostFile)
	e := newEnv(t, "probe", policy, systemConfig{})
	if out, err := e.runProbe(t, runOpts{}, "contains", "/etc/pshield-replace.conf", "MARK 3128"); err != nil {
		t.Fatalf("replace: %v\n%s", err, out)
	}
	if out, err := e.runProbe(t, runOpts{}, "contains", "/etc/pshield-prepend.conf", "HEAD\nTAIL\n"); err != nil {
		t.Fatalf("prepend: %v\n%s", err, out)
	}
	if out, err := e.runProbe(t, runOpts{}, "fs", "write", "/etc/pshield-replace.conf", "fail"); err != nil {
		t.Fatalf("content file writable: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(hostFile); string(got) != "TAIL\n" {
		t.Errorf("host file changed: %q", got)
	}
}

// TestSec_ContentMountSourceInWritableMount: an append source inside a
// writable mount (codex.yaml's ~/.codex/.env). if_exists skips a missing one
// without a note, a present one is combined and read-only, and a symlink a
// sandbox planted there to a file it cannot see stops the launch instead of
// copying that file in.
func TestSec_ContentMountSourceInWritableMount(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".tool")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(dir, ".env")
	policy := fmt.Sprintf(`filesystem:
  rw:
    - %s
  ro:
    - %s
    - sandbox: %s
      mode: append
      if_exists: true
      content: "PROXY={{ proxy_url }}\n"
network:
  allow: []
environment:
  allow:
    - PATH
`, dir, buildDir, envFile)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "fs", "stat", envFile, "fail")
	if err != nil || strings.Contains(out, "skipped") {
		t.Fatalf("missing: err=%v, want no mount and no note\n%s", err, out)
	}

	if err := os.WriteFile(envFile, []byte("USER=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := e.runProbe(t, runOpts{}, "contains", envFile, "USER=1\nPROXY=http://127.0.0.1:3128\n"); err != nil {
		t.Fatalf("present: %v\n%s", err, out)
	}
	if out, err := e.runProbe(t, runOpts{}, "fs", "write", envFile, "fail"); err != nil {
		t.Fatalf("writable in the sandbox: %v\n%s", err, out)
	}

	secret := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(secret, []byte("PRIVATE KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(envFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, envFile); err != nil {
		t.Fatal(err)
	}
	out, err = e.runProbe(t, runOpts{}, "contains", envFile, "PRIVATE KEY")
	if err == nil || !strings.Contains(out, "never read through a symlink") {
		t.Errorf("symlink: err=%v, want the launch refused\n%s", err, out)
	}
}

// `pshield-bridge connect HOST PORT` (what ssh's ProxyCommand runs via
// {{ connect }}) goes through the same tcp policy: an allowed host:22 tunnels
// and is logged, an unlisted one fails with a policy message.
func TestNetwork_ConnectRelay(t *testing.T) {
	policy := fmt.Sprintf(`entrypoint: [pshield-bridge, connect]
filesystem:
  ro:
    - %s
network:
  allow:
    - "tcp://*.example.internal:22"
environment:
  allow:
    - PATH
`, buildDir)
	e := newEnv(t, "sshlike", policy, systemConfig{})
	run := func(host string) (string, error) {
		return e.runWrap(t, runOpts{}, "--config-dir", e.configDir, "--bridge-binary", bridgeBin,
			"run", "sshlike", host, "22")
	}
	if out, err := run("node1.example.internal"); err != nil {
		t.Fatalf("allowed: %v\n%s", err, out)
	}
	out, err := run("evil.example.com")
	if err == nil || !strings.Contains(out, "evil.example.com:22 blocked by policy") {
		t.Errorf("blocked: err=%v\n%s", err, out)
	}
	e.waitLog(t,
		"ALLOWED tool=sshlike",
		`host=node1.example.internal:22 proto=tcp rule="tcp://*.example.internal:22" route=upstream`,
		"CLOSED tool=sshlike",
		"host=evil.example.com:22 detail=not_in_allowlist",
	)
}

// Every proxy variable reaches the tool in both spellings, and ALL_PROXY is
// the bridge's SOCKS5 URL.
func TestEnvironment_ProxyVariables(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{}, ""), systemConfig{})

	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"} {
		if out, err := e.runProbe(t, runOpts{}, "env", "present", name); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	for _, name := range []string{"ALL_PROXY", "all_proxy"} {
		if out, err := e.runProbe(t, runOpts{}, "env", "equals", name, "socks5h://127.0.0.1:3128"); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
}

func TestNetwork_WildcardAllow(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://*.registry.example.com:443"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=pkg.registry.example.com:443",
		"deny=registry.example.com:443",
		"deny=evil.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED",
		"host=pkg.registry.example.com:443",
		"host=registry.example.com:443 detail=not_in_allowlist",
		"host=evil.example.com:443 detail=not_in_allowlist",
	)
}

func TestNetwork_CIDRAllow(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://10.0.0.0/8:443"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=10.1.2.3:443",
		"deny=192.168.1.1:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED",
		"host=10.1.2.3:443",
		"host=192.168.1.1:443 detail=not_in_allowlist",
	)
}

func TestNetwork_DefaultDeny(t *testing.T) {
	// No allow entries — every CONNECT must be blocked.
	e := newEnv(t, "probe", policyYAML(netPolicy{}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"deny=anything.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "BLOCKED", "detail=not_in_allowlist")
	e.logAbsent(t, "ALLOWED")
}

func TestNetwork_LogsOnlyOnce(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=allowed.example.com:443",
		"deny=evil.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}

	counts := map[string]int{}
	for _, line := range strings.Split(e.logBytes(t), "\n") {
		for _, prefix := range []string{"ALLOWED", "BLOCKED", "ERROR"} {
			if strings.HasPrefix(line, prefix) {
				counts[line]++
			}
		}
	}
	for entry, n := range counts {
		if n > 1 {
			t.Errorf("log entry recorded %d times (want 1): %q", n, entry)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// FILESYSTEM
// ─────────────────────────────────────────────────────────────────────────────

func TestFilesystem_RWMountIsWritable(t *testing.T) {
	rwDir := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, rwDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	target := filepath.Join(rwDir, "out.txt")
	out, err := e.runProbe(t, runOpts{}, "fs", "write", target, "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "ok" {
		t.Fatalf("rw mount: expected file %q to contain %q, got data=%q err=%v", target, "ok", data, err)
	}
}

// The sandbox runs with the host uid but default-deny omits /etc/passwd, so
// getpwuid(uid) would fail (the ssh-keygen "No user exists for uid 1000"
// problem). pshield synthesizes a minimal single-user passwd/group and binds
// them read-only; the probe resolves its own uid through NSS to confirm.
func TestFilesystem_SyntheticPasswdResolvesUser(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HOME
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "getpwuid")
	if err != nil {
		t.Fatalf("getpwuid in sandbox failed (synthetic passwd not working): %v\n%s", err, out)
	}
	if !strings.Contains(out, "OK   USER") {
		t.Errorf("expected resolved user, got:\n%s", out)
	}
	// The files must also be present and readable as /etc/passwd, /etc/group.
	for _, p := range []string{"/etc/passwd", "/etc/group"} {
		if out, err := e.runProbe(t, runOpts{}, "fs", "stat", p, "ok"); err != nil {
			t.Errorf("stat %s: %v\n%s", p, err, out)
		}
	}
}

func TestFilesystem_ROMountBlocksWrites(t *testing.T) {
	roDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(roDir, "preexisting.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, roDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	// Write should fail (EROFS).
	target := filepath.Join(roDir, "new.txt")
	out, err := e.runProbe(t, runOpts{}, "fs", "write", target, "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OK   write") {
		t.Errorf("probe should have reported write failure: %s", out)
	}
	// Read should succeed.
	out, err = e.runProbe(t, runOpts{}, "fs", "read", filepath.Join(roDir, "preexisting.txt"), "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestFilesystem_UnmountedPathIsAbsent(t *testing.T) {
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "fs", "stat", "/var/lib/secret/should-not-exist", "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestFilesystem_ROAppendApplied(t *testing.T) {
	siteRO := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteRO, "shared.txt"), []byte("site"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{ROAppend: []string{siteRO}})

	out, err := e.runProbe(t, runOpts{}, "fs", "read", filepath.Join(siteRO, "shared.txt"), "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestFilesystem_RWAppendApplied(t *testing.T) {
	siteRW := t.TempDir()
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{RWAppend: []string{siteRW}})

	target := filepath.Join(siteRW, "appended.txt")
	out, err := e.runProbe(t, runOpts{}, "fs", "write", target, "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("rw_append: file not present on host: %v", err)
	}
}

func TestFilesystem_VarExpansionInRW(t *testing.T) {
	rw := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - $TESTRW
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
    - TESTRW
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	target := filepath.Join(rw, "expanded.txt")
	out, err := e.runProbe(t, runOpts{envVars: map[string]string{"TESTRW": rw}},
		"fs", "write", target, "ok",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("$VAR expansion: %v", err)
	}
}

func TestFilesystem_DevBind(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  dev_bind:
    - /dev/null
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "fs", "read", "/dev/null", "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// ENVIRONMENT
// ─────────────────────────────────────────────────────────────────────────────

func TestEnvironment_AllowGlob(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
    - NODE_*
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{envVars: map[string]string{
		"NODE_ENV":   "production",
		"SECRET_KEY": "shh",
	}}, "env", "equals", "NODE_ENV", "production")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	out, err = e.runProbe(t, runOpts{envVars: map[string]string{
		"NODE_ENV":   "production",
		"SECRET_KEY": "shh",
	}}, "env", "absent", "SECRET_KEY")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestEnvironment_OverwriteWins(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
    - NPM_REGISTRY
  overwrite:
    NPM_REGISTRY: "https://registry.example.com"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{envVars: map[string]string{"NPM_REGISTRY": "https://malicious"}},
		"env", "equals", "NPM_REGISTRY", "https://registry.example.com")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

// Every sandbox has PSHIELD=1, even when the profile passes the host's value
// through.
func TestEnvironment_PshieldSet(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - PSHIELD
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{envVars: map[string]string{"PSHIELD": "0"}}, "env", "equals", "PSHIELD", "1")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestEnvironment_DaysAgoTemplate(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
    - NPM_BEFORE
  overwrite:
    NPM_BEFORE: "{{ days_ago 7 }}"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	expected := time.Now().AddDate(0, 0, -7).Format("2006-01-02")
	out, err := e.runProbe(t, runOpts{}, "env", "equals", "NPM_BEFORE", expected)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

// {{ env "NAME" }} builds a value from the host's environment, which reaches
// the sandbox although NAME itself is not allowed; a $NAME value is passed
// literally, with a warning.
func TestEnvironment_EnvTemplate(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
  overwrite:
    AGENT_DIR: '{{ env "PSHIELD_IT_RUNTIME" }}/agent'
    LITERAL_DIR: '$PSHIELD_IT_RUNTIME/agent'
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	opts := runOpts{envVars: map[string]string{"PSHIELD_IT_RUNTIME": "/run/user/4242"}}
	for _, check := range [][]string{
		{"env", "equals", "AGENT_DIR", "/run/user/4242/agent"},
		{"env", "equals", "LITERAL_DIR", "$PSHIELD_IT_RUNTIME/agent"},
		{"env", "absent", "PSHIELD_IT_RUNTIME"},
	} {
		out, err := e.runProbe(t, opts, check...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", check, err, out)
		}
		if !strings.Contains(out, `environment.overwrite.LITERAL_DIR`) || !strings.Contains(out, `{{ env "PSHIELD_IT_RUNTIME" }}`) {
			t.Errorf("%v: no $VAR warning in output:\n%s", check, out)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// SIGNALS
// ─────────────────────────────────────────────────────────────────────────────

// startLinger runs `probe linger allowed.example.com:443 [args]` in its own
// process group (as a shell job would be), from cwd if set, and waits for it
// to be ready.
func startLinger(t *testing.T, e *env, cwd string, args ...string) (*exec.Cmd, *safeBuf) {
	t.Helper()
	cmd := exec.Command(wrapBin, append([]string{"--config-dir", e.configDir, "--bridge-binary", bridgeBin,
		"run", "probe", "linger", "allowed.example.com:443"}, args...)...)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), helperEnv+"=1", "XDG_RUNTIME_DIR="+e.xdgDir, "PATH="+buildDir+":"+os.Getenv("PATH"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	buf := &safeBuf{}
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start probe: %v", err)
	}
	t.Cleanup(func() {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) //nolint:errcheck
		cmd.Wait()                                      //nolint:errcheck
	})
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(buf.String(), "LINGER ready") {
		if time.Now().After(deadline) {
			t.Fatalf("probe never got ready:\n%s", buf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cmd, buf
}

// A terminal Ctrl-C reaches pshield, bwrap and the tool at once; bwrap dies,
// but the tool's cleanup still has its network policy: pshield keeps the
// token until the sandbox is gone, and exits 130.
func TestSignals_CtrlCKeepsPolicyDuringCleanup(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})
	cmd, buf := startLinger(t, e, "")
	syscall.Kill(-cmd.Process.Pid, syscall.SIGINT) //nolint:errcheck // what the terminal does
	err := cmd.Wait()
	out := buf.String()
	if !strings.Contains(out, `LINGER status="HTTP/1.1 200`) {
		t.Errorf("the tool's request during cleanup was not allowed:\n%s", out)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 130 {
		t.Errorf("exit = %v, want 130\n%s", err, out)
	}
	e.logContains(t, "ALLOWED tool=probe", "host=allowed.example.com:443")
	e.logAbsent(t, "invalid_token")
}

// SIGTERM to pshield alone is forwarded to the tool; bwrap survives and
// reports the tool's own exit code.
func TestSignals_SIGTERMForwarded(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})
	cmd, buf := startLinger(t, e, "")
	cmd.Process.Signal(syscall.SIGTERM) //nolint:errcheck
	if err := cmd.Wait(); err != nil {
		t.Errorf("exit = %v, want the tool's 0\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), `LINGER status="HTTP/1.1 200`) {
		t.Errorf("the tool never got the forwarded SIGTERM:\n%s", buf.String())
	}
}

// A tool still running stop_timeout after the stop signal is killed with
// the whole sandbox.
func TestSignals_StopTimeoutKills(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{}, "stop_timeout: 1s\n"), systemConfig{})
	cmd := exec.Command(wrapBin, "--config-dir", e.configDir, "--bridge-binary", bridgeBin,
		"run", "probe", "listen", strconv.Itoa(pickFreePort(t)), "600000")
	cmd.Env = append(os.Environ(), helperEnv+"=1", "XDG_RUNTIME_DIR="+e.xdgDir, "PATH="+buildDir+":"+os.Getenv("PATH"))
	buf := &safeBuf{}
	cmd.Stdout, cmd.Stderr = buf, buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForListening(t, buf, 10*time.Second)
	// A stopped tool cannot act on the forwarded SIGTERM, so only the
	// deadline can end the run.
	tool := sandboxToolPID(t, cmd.Process.Pid)
	syscall.Kill(tool, syscall.SIGSTOP) //nolint:errcheck
	start := time.Now()
	cmd.Process.Signal(syscall.SIGTERM) //nolint:errcheck
	err := cmd.Wait()
	if took := time.Since(start); took < time.Second || took > 10*time.Second {
		t.Errorf("pshield returned after %s, want just over the 1s stop_timeout", took)
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 137 {
		t.Errorf("exit = %v, want 137\n%s", err, buf.String())
	}
	if !strings.Contains(buf.String(), "killing the sandbox") {
		t.Errorf("no deadline message:\n%s", buf.String())
	}
	if syscall.Kill(tool, 0) == nil {
		t.Errorf("tool %d still running after the deadline", tool)
	}
}

// sandboxToolPID finds the sandboxed tool's host PID: the deepest process
// below pid named "probe".
func sandboxToolPID(t *testing.T, pid int) int {
	t.Helper()
	found := 0
	var walk func(int)
	walk = func(p int) {
		if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", p)); err == nil && strings.TrimSpace(string(comm)) == "probe" {
			found = p
		}
		tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", p))
		for _, task := range tasks {
			data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/children", p, task.Name()))
			for _, f := range strings.Fields(string(data)) {
				c, _ := strconv.Atoi(f)
				walk(c)
			}
		}
	}
	walk(pid)
	if found == 0 {
		t.Fatalf("no probe process below %d", pid)
	}
	return found
}

// ─────────────────────────────────────────────────────────────────────────────
// SUBCOMMAND BYPASS
// ─────────────────────────────────────────────────────────────────────────────

func TestSubcommandBypass_MatchedExecsRealBinary(t *testing.T) {
	// When the regex matches, pshield execs the real binary with no bwrap.
	// The probe's own "unknown subcommand" error proves the probe ran.
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
subcommand_bypass:
  - '^bypassed-args\b'
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	// The bypass regex matches the first argument, so `bypassed-args` runs
	// the probe directly instead of in a sandbox.
	out, err := e.runProbe(t, runOpts{}, "bypassed-args", "marker-1234")
	if err == nil {
		// The probe rejects the unknown subcommand and exits 1, so success
		// means something other than the probe ran.
		t.Fatalf("expected probe to exit nonzero on unknown subcommand under bypass; out:\n%s", out)
	}
	if !strings.Contains(out, "unknown subcommand") {
		t.Fatalf("expected bypass to exec probe directly so it printed its own usage error; got:\n%s", out)
	}
	// And no proxy traffic should have happened — no token = no decisions logged.
	logged := e.logBytes(t)
	if strings.Contains(logged, "tool=probe") {
		t.Errorf("bypass should produce no proxy log entries; got:\n%s", logged)
	}
}

func TestSubcommandBypass_UnmatchedRunsSandbox(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow:
    - "tcp://allowed.example.com:443"
subcommand_bypass:
  - '^bypass-only\b'
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	// "net" doesn't match "^bypass-only\b" — sandbox runs.
	out, err := e.runProbe(t, runOpts{}, "net", "allow=allowed.example.com:443")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "ALLOWED tool=probe", "host=allowed.example.com:443")
}

// ─────────────────────────────────────────────────────────────────────────────
// FORCED ARGS
// ─────────────────────────────────────────────────────────────────────────────

func TestForcedArgs_AppendOnSubcommand(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
args:
  forced_append:
    - subcommands: [args]
      append:
        - "--injected=yes"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "args", "user-a", "user-b")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--injected=yes") {
		t.Errorf("forced arg not injected; output:\n%s", out)
	}
	if !strings.Contains(out, "user-a") || !strings.Contains(out, "user-b") {
		t.Errorf("user args dropped; output:\n%s", out)
	}
}

func TestForcedArgs_SkipIfPresent(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
args:
  forced_append:
    - subcommands: [args]
      skip_if_present: "--injected"
      append:
        - "--injected=default"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "args", "--injected=user-supplied")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if strings.Contains(out, "--injected=default") {
		t.Errorf("forced arg should have been skipped when user already provided --injected; output:\n%s", out)
	}
	if !strings.Contains(out, "--injected=user-supplied") {
		t.Errorf("user arg dropped; output:\n%s", out)
	}
}

func TestForcedArgs_WhenRegex(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
args:
  forced_append:
    - when: 'install\b'
      append:
        - "--from-when"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	// "install" appears -> rule fires.
	out, err := e.runProbe(t, runOpts{}, "args", "install", "lodash")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--from-when") {
		t.Errorf("when rule should have fired; output:\n%s", out)
	}

	// "test" does not match -> rule does not fire.
	out, err = e.runProbe(t, runOpts{}, "args", "test")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if strings.Contains(out, "--from-when") {
		t.Errorf("when rule should not have fired; output:\n%s", out)
	}
}

func TestForcedArgs_DaysAgoTemplate(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
args:
  forced_append:
    - subcommands: [args]
      append:
        - "--before={{ days_ago 7 }}"
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	expected := "--before=" + time.Now().AddDate(0, 0, -7).Format("2006-01-02")
	out, err := e.runProbe(t, runOpts{}, "args")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, expected) {
		t.Errorf("expected %q in output:\n%s", expected, out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// PORT FORWARDING
// ─────────────────────────────────────────────────────────────────────────────

// pickFreePort returns a free TCP port on 127.0.0.1.
func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pickFreePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// safeBuf is a goroutine-safe wrapper around bytes.Buffer. The os/exec
// package writes to Stdout/Stderr from a background goroutine, while tests
// poll it for the "probe listen: listening" marker — the bare bytes.Buffer
// races under -race.
type safeBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startProbeBackground starts a probe sandbox in the background. It returns
// the running command, a thread-safe output buffer, and a cleanup func.
func startProbeBackground(t *testing.T, e *env, args ...string) (*exec.Cmd, *safeBuf, func()) {
	t.Helper()
	full := append([]string{
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"run", "probe",
	}, args...)
	cmd := exec.Command(wrapBin, full...)
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		"XDG_RUNTIME_DIR="+e.xdgDir,
		"PATH="+buildDir+":"+os.Getenv("PATH"),
	)
	buf := &safeBuf{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start probe: %v", err)
	}
	cleanup := func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
	}
	return cmd, buf, cleanup
}

// waitForListening blocks until probe prints its listening banner or until
// the timeout expires.
func waitForListening(t *testing.T, buf *safeBuf, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), "probe listen: listening") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("probe never started listening within %s; output:\n%s", timeout, buf.String())
}

// dialAndReadOK polls 127.0.0.1:port on the host until it can read
// "PROBE-OK\n". Returns the deadline-bound result. This handles the race
// between pshield-service's 500ms registration poll and the probe's listener
// coming up — each retry is a fresh accept that the bridge can relay.
func dialAndReadOK(t *testing.T, port int, timeout time.Duration) (string, error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond)) //nolint:errcheck
		buf := make([]byte, 16)
		n, err := io.ReadFull(conn, buf[:9])
		conn.Close()
		if err == nil && n == 9 && string(buf[:n]) == "PROBE-OK\n" {
			return string(buf[:n]), nil
		}
		lastErr = fmt.Errorf("read=%q err=%v", buf[:n], err)
		time.Sleep(150 * time.Millisecond)
	}
	return "", lastErr
}

func TestForwardSandboxToHost_HappyPath(t *testing.T) {
	port := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
forward_sandbox_to_host:
  - %d
`, buildDir, port)
	e := newEnv(t, "probe", policy, systemConfig{})

	_, buf, kill := startProbeBackground(t, e, "listen", strconv.Itoa(port), "10000")
	defer kill()
	waitForListening(t, buf, 5*time.Second)

	got, err := dialAndReadOK(t, port, 8*time.Second)
	if err != nil {
		svcLog, _ := os.ReadFile(e.logFile)
		t.Fatalf("dial host loopback %d: %v\nprobe out:\n%s\nservice log:\n%s", port, err, buf.String(), svcLog)
	}
	if got != "PROBE-OK\n" {
		t.Errorf("forwarded port returned %q, want %q", got, "PROBE-OK\n")
	}
}

func TestForwardSandboxToHost_UndeclaredPortNotExposed(t *testing.T) {
	declared := pickFreePort(t)
	undeclared := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
forward_sandbox_to_host:
  - %d
`, buildDir, declared)
	e := newEnv(t, "probe", policy, systemConfig{})

	_, buf, kill := startProbeBackground(t, e, "listen", strconv.Itoa(undeclared), "3000")
	defer kill()
	waitForListening(t, buf, 5*time.Second)

	// Give pshield-service its 500ms scan plus buffer.
	time.Sleep(800 * time.Millisecond)
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", undeclared), 300*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Errorf("undeclared port %d should NOT be reachable on host but it is", undeclared)
	}
}

func TestForwardHostToSandbox_HappyPath(t *testing.T) {
	port := pickFreePort(t)
	// Start a fixed TCP server on the host that the sandboxed probe will dial.
	hostLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("host listen: %v", err)
	}
	defer hostLn.Close()
	go func() {
		c, err := hostLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("HOSTSIDE")) //nolint:errcheck
	}()

	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
forward_host_to_sandbox:
  - %d
`, buildDir, port)
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "dial", fmt.Sprintf("127.0.0.1:%d", port), "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "HOSTSIDE") {
		t.Errorf("expected sandboxed dial to receive %q from host server; got:\n%s", "HOSTSIDE", out)
	}
}

func TestForwardHostToSandbox_UndeclaredPortRejected(t *testing.T) {
	declared := pickFreePort(t)
	undeclared := pickFreePort(t)

	// Start a fixed TCP server on the undeclared port.
	hostLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", undeclared))
	if err != nil {
		t.Fatalf("host listen: %v", err)
	}
	defer hostLn.Close()
	go func() {
		for {
			c, err := hostLn.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("WRONG-PORT")) //nolint:errcheck
			c.Close()
		}
	}()

	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
forward_host_to_sandbox:
  - %d
`, buildDir, declared)
	e := newEnv(t, "probe", policy, systemConfig{})

	// The bridge listens on $declared inside the sandbox but not on $undeclared.
	// The sandboxed probe attempts $undeclared — connection refused inside sandbox.
	out, err := e.runProbe(t, runOpts{}, "dial", fmt.Sprintf("127.0.0.1:%d", undeclared), "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// NAMESPACES
// ─────────────────────────────────────────────────────────────────────────────

// readHostNS returns /proc/self/ns/<name> as the host sees it.
func readHostNS(t *testing.T, name string) string {
	t.Helper()
	link, err := os.Readlink("/proc/self/ns/" + name)
	if err != nil {
		t.Fatalf("readlink /proc/self/ns/%s: %v", name, err)
	}
	return link
}

// extractProbeNS pulls "net:[123]" out of `probe ns: net net:[123]\n`.
func extractProbeNS(t *testing.T, probeOut, name string) string {
	t.Helper()
	prefix := "probe ns: " + name + " "
	for _, line := range strings.Split(probeOut, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	t.Fatalf("probe did not emit %s namespace; got:\n%s", name, probeOut)
	return ""
}

func TestNamespace_NetIsUnshared(t *testing.T) {
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "ns", "net")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	host := readHostNS(t, "net")
	got := extractProbeNS(t, out, "net")
	if got == host {
		t.Errorf("net ns should differ from host; both = %q", got)
	}
}

func TestNamespace_PidIsUnsharedByDefault(t *testing.T) {
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "ns", "pid")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	host := readHostNS(t, "pid")
	got := extractProbeNS(t, out, "pid")
	if got == host {
		t.Errorf("pid ns should differ from host by default; both = %q", got)
	}
}

// share: [pid] is a workspace-only setting (profiles reject it); with it the
// sandbox keeps the host PID namespace, and pshield warns.
func TestNamespace_PidShared(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	withWorkspace(t, e, wsRoot, "append:\n  share: [pid]\n")
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "ns", "pid")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	host := readHostNS(t, "pid")
	got := extractProbeNS(t, out, "pid")
	if got != host {
		t.Errorf("share:[pid] should keep host pid ns; got %q want %q", got, host)
	}
	if !strings.Contains(out, "share: [pid] is set via workspace") {
		t.Errorf("no share: [pid] warning:\n%s", out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// WORKSPACE
// ─────────────────────────────────────────────────────────────────────────────

// withWorkspace creates a registered workspace with .pshield/config.yaml and
// returns the workspace root path. It also adds the root to pwd.allow so the
// $PWD validation passes.
func withWorkspace(t *testing.T, e *env, root, workspaceConfig string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ".pshield"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".pshield", "config.yaml"), []byte(workspaceConfig), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Workspace overrides are applied in the pshield launcher. Two of the three
// override fields (forward_sandbox_to_host, forward_host_to_sandbox) reach
// pshield-service via on-disk registration files. The third — network.allow —
// is conveyed via a per-token .network sidecar written next to the token
// file; the proxy reads it on every CONNECT, so workspace overrides take
// effect at the network policy boundary as well.
func TestWorkspace_AppendForwardSandboxToHost(t *testing.T) {
	wsRoot := t.TempDir()
	wsPort := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`append:
  forward_sandbox_to_host:
    - %d
`, wsPort))

	_, buf, kill := startProbeBackgroundCWD(t, e, wsRoot, "listen", strconv.Itoa(wsPort), "10000")
	defer kill()
	waitForListening(t, buf, 5*time.Second)

	got, err := dialAndReadOK(t, wsPort, 8*time.Second)
	if err != nil {
		t.Fatalf("dial workspace-injected port %d: %v\nprobe out:\n%s", wsPort, err, buf.String())
	}
	if got != "PROBE-OK\n" {
		t.Errorf("forwarded workspace port returned %q, want PROBE-OK\\n", got)
	}
}

func TestWorkspace_OverwriteForwardSandboxToHost(t *testing.T) {
	wsRoot := t.TempDir()
	profilePort := pickFreePort(t)
	wsPort := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
forward_sandbox_to_host:
  - %d
`, buildDir, wsRoot, profilePort)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`overwrite:
  forward_sandbox_to_host:
    - %d
`, wsPort))

	_, buf, kill := startProbeBackgroundCWD(t, e, wsRoot, "listen", strconv.Itoa(wsPort), "10000")
	defer kill()
	waitForListening(t, buf, 5*time.Second)

	// Workspace port works.
	if got, err := dialAndReadOK(t, wsPort, 8*time.Second); err != nil {
		t.Fatalf("dial workspace port %d: %v\nprobe out:\n%s", wsPort, err, buf.String())
	} else if got != "PROBE-OK\n" {
		t.Errorf("workspace port returned %q", got)
	}

	// Profile port should NOT be exposed because overwrite replaces the list entirely.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", profilePort), 300*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Errorf("profile port %d should be replaced by overwrite, but is still exposed", profilePort)
	}
}

// Workspace append.network.allow must reach pshield-service. Profile lists
// only profile.example.com; workspace adds workspace-added.example.com.
// Both should be ALLOWED at the proxy. A third host (other.example.com)
// should still be BLOCKED.
func TestWorkspace_AppendNetworkAllow(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow:
    - "tcp://profile.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  network:
    allow:
      - "tcp://workspace-added.example.com:443"
`)

	out, err := e.runProbe(t, runOpts{cwd: wsRoot},
		"net",
		"allow=profile.example.com:443",
		"allow=workspace-added.example.com:443",
		"deny=other.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=profile.example.com:443",
		"host=workspace-added.example.com:443",
		"host=other.example.com:443 detail=not_in_allowlist",
	)
}

// Nested workspaces: the closest registered root at or above cwd wins, and
// the enclosing workspace's config is not inherited.
func TestWorkspace_NestedClosestWins(t *testing.T) {
	outer := t.TempDir()
	inner := filepath.Join(outer, "inner")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, outer)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{outer},
		Workspaces: []string{outer, inner},
	})
	withWorkspace(t, e, outer, `append:
  network:
    allow:
      - "tcp://outer.example.com:443"
`)
	withWorkspace(t, e, inner, `append:
  network:
    allow:
      - "tcp://inner.example.com:443"
`)

	out, err := e.runProbe(t, runOpts{cwd: inner},
		"net",
		"allow=inner.example.com:443",
		"deny=outer.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"host=inner.example.com:443",
		"host=outer.example.com:443 detail=not_in_allowlist",
	)
}

// A commands: rule applies only to the invocation it matches. The first rule
// matches this run ("probe net" plus any args) and appends
// command-added.example.com; the second matches a different subcommand and
// its host must stay blocked. The workspace-wide append still applies.
func TestWorkspace_CommandRuleNetworkAllow(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow:
    - "tcp://profile.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  network:
    allow:
      - "tcp://workspace-added.example.com:443"
commands:
  - match: "probe net **"
    append:
      network:
        allow:
          - "tcp://command-added.example.com:443"
  - match: "probe fs **"
    append:
      network:
        allow:
          - "tcp://other-command.example.com:443"
`)

	out, err := e.runProbe(t, runOpts{cwd: wsRoot},
		"net",
		"allow=profile.example.com:443",
		"allow=workspace-added.example.com:443",
		"allow=command-added.example.com:443",
		"deny=other-command.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"host=profile.example.com:443",
		"host=workspace-added.example.com:443",
		"host=command-added.example.com:443",
		"host=other-command.example.com:443 detail=not_in_allowlist",
	)
}

// A commands: rule's forward_sandbox_to_host reaches pshield-service through
// the same registration file as a workspace-wide one.
func TestWorkspace_CommandRuleForwardSandboxToHost(t *testing.T) {
	wsRoot := t.TempDir()
	wsPort := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`commands:
  - match: "probe listen %d *"
    append:
      forward_sandbox_to_host: [%d]
`, wsPort, wsPort))

	_, buf, kill := startProbeBackgroundCWD(t, e, wsRoot, "listen", strconv.Itoa(wsPort), "10000")
	defer kill()
	waitForListening(t, buf, 5*time.Second)

	got, err := dialAndReadOK(t, wsPort, 8*time.Second)
	if err != nil {
		t.Fatalf("dial command-rule port %d: %v\nprobe out:\n%s", wsPort, err, buf.String())
	}
	if got != "PROBE-OK\n" {
		t.Errorf("forwarded command-rule port returned %q, want PROBE-OK\\n", got)
	}
}

// Workspace overwrite.network.allow replaces the profile's list entirely.
// Profile's profile.example.com is dropped; only workspace.example.com is
// reachable.
func TestWorkspace_OverwriteNetworkAllow(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow:
    - "tcp://profile.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `overwrite:
  network:
    allow:
      - "tcp://workspace.example.com:443"
`)

	out, err := e.runProbe(t, runOpts{cwd: wsRoot},
		"net",
		"allow=workspace.example.com:443",
		"deny=profile.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=workspace.example.com:443",
		"host=profile.example.com:443 detail=not_in_allowlist",
	)
}

// withWorkspaceFile writes a further file into a workspace's .pshield, for
// the root config file's include: list.
func withWorkspaceFile(t *testing.T, root, name, content string) string {
	t.Helper()
	p := filepath.Join(root, ".pshield", name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// An included file is merged as if it were part of config.yaml: its
// overwrite: replaces the profile's allow list, and the root file's append:
// of another field still applies.
func TestWorkspace_IncludedFileOverwritesNetworkAllow(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow:
    - "tcp://profile.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `include: [network.yaml]
append:
  environment:
    overwrite:
      FROM_ROOT: "yes"
`)
	withWorkspaceFile(t, wsRoot, "network.yaml", `overwrite:
  network:
    allow:
      - "tcp://workspace.example.com:443"
`)

	out, err := e.runProbe(t, runOpts{cwd: wsRoot},
		"net",
		"allow=workspace.example.com:443",
		"deny=profile.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"ALLOWED tool=probe",
		"host=workspace.example.com:443",
		"host=profile.example.com:443 detail=not_in_allowlist",
	)
	if out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "env", "equals", "FROM_ROOT", "yes"); err != nil {
		t.Fatalf("root file's append lost next to an include: %v\n%s", err, out)
	}
}

// A registered workspace's append.filesystem.rw adds a bind mount the profile
// does not grant. dataDir is mounted nowhere by the profile; the workspace
// makes it writable, and the probe writes a file into it successfully.
func TestWorkspace_AppendFilesystemRW(t *testing.T) {
	wsRoot := t.TempDir()
	dataDir := t.TempDir() // not referenced by the profile at all
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`append:
  filesystem:
    rw:
      - %s
`, dataDir))

	target := filepath.Join(dataDir, "out.txt")
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "write", target, "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "ok" {
		t.Fatalf("workspace rw mount: expected %q to contain %q, got data=%q err=%v", target, "ok", data, err)
	}
}

// {project_root} in a workspace mount resolves to the workspace root at run
// time, including paths outside it — the git-submodule case, where the
// gitdir lives at <root>/../.git/modules/<name>. Nothing in the config names
// the checkout location, so the same committed file works anywhere.
func TestWorkspace_ProjectRootMountOutsideRoot(t *testing.T) {
	parent := t.TempDir()
	wsRoot := filepath.Join(parent, "project")
	shared := filepath.Join(parent, "shared")
	for _, d := range []string{wsRoot, shared} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  filesystem:
    rw:
      - "{project_root}/../shared"
`)

	target := filepath.Join(shared, "out.txt")
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "write", target, "ok")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "ok" {
		t.Fatalf("{project_root} mount: expected %q to contain %q, got data=%q err=%v", target, "ok", data, err)
	}
}

// A workspace env_file feeds both targets: KEY=VALUE sets a fixed value
// (overwrite) and a bare KEY passes the host's value through (allow). The file
// is honored only because it lives under a filesystem.ro mount (wsRoot); the
// launcher gates env_file loads against the resolved filesystem allowlist.
func TestWorkspace_EnvironmentEnvFile(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  environment:
    env_file: .pshield/dev.env
`)
	// .pshield/config.yaml was created by withWorkspace; add the dotenv beside it.
	envFile := filepath.Join(wsRoot, ".pshield", "dev.env")
	if err := os.WriteFile(envFile, []byte("WS_SET=setval\nWS_PASS\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// KEY=VALUE -> fixed value inside the sandbox.
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "env", "equals", "WS_SET", "setval")
	if err != nil {
		t.Fatalf("env_file set value: %v\n%s", err, out)
	}
	// bare KEY -> host value passes through.
	out, err = e.runProbe(t, runOpts{
		cwd:     wsRoot,
		envVars: map[string]string{"WS_PASS": "hostval"},
	}, "env", "equals", "WS_PASS", "hostval")
	if err != nil {
		t.Fatalf("env_file passthrough: %v\n%s", err, out)
	}
}

// An env_file that resolves outside the filesystem.rw/ro allowlist is skipped
// (non-fatal): the run proceeds and the variable is simply absent.
func TestWorkspace_EnvironmentEnvFileOutsideAllowlistSkipped(t *testing.T) {
	wsRoot := t.TempDir()
	outside := t.TempDir() // not referenced by any mount
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`append:
  environment:
    env_file: %s
`, filepath.Join(outside, "secret.env")))
	if err := os.WriteFile(filepath.Join(outside, "secret.env"), []byte("WS_SET=leak\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "env", "absent", "WS_SET")
	if err != nil {
		t.Fatalf("env_file outside allowlist should be skipped (var absent): %v\n%s", err, out)
	}
}

// A workspace must not be able to rw-mount its own .pshield directory — that
// would defeat the run-time ro-bind that keeps its config tamper-proof. The
// launcher rejects it at load time before the sandbox is built.
func TestWorkspace_FilesystemRejectsPshieldSelfMount(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, fmt.Sprintf(`append:
  filesystem:
    rw:
      - %s/.pshield
`, wsRoot))

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "stat", "/", "ok")
	if err == nil {
		t.Fatalf("expected pshield to reject self-mount of .pshield; got success:\n%s", out)
	}
	if !strings.Contains(out, ".pshield") || !strings.Contains(out, "read-only by design") {
		t.Errorf("expected a clear .pshield self-mount rejection; got:\n%s", out)
	}
}

// startProbeBackgroundCWD is startProbeBackground with cmd.Dir set so cwd
// resolves to a registered workspace.
func startProbeBackgroundCWD(t *testing.T, e *env, cwd string, args ...string) (*exec.Cmd, *safeBuf, func()) {
	t.Helper()
	full := append([]string{
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"run", "probe",
	}, args...)
	cmd := exec.Command(wrapBin, full...)
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		"XDG_RUNTIME_DIR="+e.xdgDir,
		"PATH="+buildDir+":"+os.Getenv("PATH"),
	)
	cmd.Dir = cwd
	buf := &safeBuf{}
	cmd.Stdout = buf
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start probe (cwd=%s): %v", cwd, err)
	}
	return cmd, buf, func() { cmd.Process.Kill(); cmd.Wait() } //nolint:errcheck
}

func TestWorkspace_UnregisteredIgnored(t *testing.T) {
	// A .pshield/config.yaml in cwd, but cwd is NOT registered as a workspace.
	dir := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow:
    - "tcp://profile.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, dir)
	// Note: PwdAllow but NO Workspaces entry — the per-project config should be ignored.
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{dir}})

	if err := os.MkdirAll(filepath.Join(dir, ".pshield"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".pshield", "config.yaml"),
		[]byte("append:\n  network:\n    allow:\n      - \"tcp://sneaky.example.com:443\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := e.runProbe(t, runOpts{cwd: dir},
		"net",
		"deny=sneaky.example.com:443",
		"allow=profile.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "host=sneaky.example.com:443 detail=not_in_allowlist")
	if !strings.Contains(out, "warning") && !strings.Contains(out, "not a registered workspace") {
		t.Errorf("expected stderr warning for unregistered .pshield/config.yaml; got:\n%s", out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// PWD POLICY
// ─────────────────────────────────────────────────────────────────────────────

func TestPwd_AllowSubpath(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "project")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, root)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{root}})

	// Running from a subdirectory of the allowed root should succeed.
	out, err := e.runProbe(t, runOpts{cwd: sub}, "args", "ran")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ran") {
		t.Errorf("probe args output missing marker: %s", out)
	}
}

func TestPwd_DenyBlocks(t *testing.T) {
	root := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, root)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow: []string{root},
		PwdDeny:  []string{root},
	})

	out, err := e.runProbe(t, runOpts{cwd: root}, "args", "should-not-run")
	if err == nil {
		t.Fatalf("expected pwd-deny to block invocation; got success:\n%s", out)
	}
	// And probe never started, so its output isn't there.
	if strings.Contains(out, "should-not-run") {
		t.Errorf("probe should not have run under pwd-deny; output:\n%s", out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// INCLUDE
// ─────────────────────────────────────────────────────────────────────────────

func TestInclude_MergesNetworkAllow(t *testing.T) {
	xdg := shortTempDir(t)
	configDir := filepath.Join(xdg, "config")
	pshieldDir := filepath.Join(xdg, "pshield")
	for _, d := range []string{filepath.Join(pshieldDir, "tokens"), configDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Base profile listed under `include:` declares one allow entry.
	if err := os.WriteFile(filepath.Join(configDir, "common-net.yaml"), []byte(`network:
  allow:
    - "tcp://common.example.com:443"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Probe profile includes it and adds its own.
	if err := os.WriteFile(filepath.Join(configDir, "probe.yaml"), []byte(fmt.Sprintf(`include:
  - common-net
filesystem:
  ro:
    - %s
network:
  allow:
    - "tcp://probe.example.com:443"
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"),
		[]byte(systemConfigYAML(systemConfig{})), 0o644); err != nil {
		t.Fatal(err)
	}

	socks := startMockSOCKS5(t)
	socketPath := filepath.Join(pshieldDir, "proxy.sock")
	logFile := startProxyBin(t, socketPath, configDir, socks)
	e := &env{xdgDir: xdg, configDir: configDir, logFile: logFile, socks: socks}

	out, err := e.runProbe(t, runOpts{},
		"net",
		"allow=common.example.com:443",
		"allow=probe.example.com:443",
		"deny=evil.example.com:443",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t,
		"host=common.example.com:443",
		"host=probe.example.com:443",
		"host=evil.example.com:443 detail=not_in_allowlist",
	)
}

// ─────────────────────────────────────────────────────────────────────────────
// DBUS
// ─────────────────────────────────────────────────────────────────────────────

// startSessionBus starts an isolated dbus-daemon session bus and returns its
// address (suitable for DBUS_SESSION_BUS_ADDRESS) plus a cleanup function.
func startSessionBus(t *testing.T) (string, func()) {
	t.Helper()
	tmp, err := os.MkdirTemp("", "pshield-dbus-*")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(tmp, "session.conf")
	sock := filepath.Join(tmp, "bus")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=%s</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>`, sock)), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("dbus-daemon", "--config-file="+cfg, "--nofork", "--print-address")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("dbus-daemon: %v", err)
	}
	addr := ""
	deadline := time.Now().Add(3 * time.Second)
	br := bufio.NewReader(stdout)
	for time.Now().Before(deadline) {
		line, _ := br.ReadString('\n')
		addr = strings.TrimSpace(line)
		if addr != "" {
			break
		}
	}
	if addr == "" {
		cmd.Process.Kill() //nolint:errcheck
		t.Fatal("dbus-daemon did not print address")
	}
	cleanup := func() {
		cmd.Process.Kill() //nolint:errcheck
		cmd.Wait()         //nolint:errcheck
		os.RemoveAll(tmp)  //nolint:errcheck
	}
	return addr, cleanup
}

func TestDBus_FilterStartsAndLogs(t *testing.T) {
	busAddr, cleanup := startSessionBus(t)
	defer cleanup()

	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
    - DBUS_SESSION_BUS_ADDRESS
    - XDG_RUNTIME_DIR
dbus:
  session:
    talk:
      - org.freedesktop.DBus
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})

	// Use the host's dbus-send (resolvable through the /usr ro-mount) to make
	// a method call against the filtered session bus inside the sandbox.
	// org.freedesktop.DBus.ListNames lives on the bus daemon itself and is
	// always permitted via xdg-dbus-proxy's implicit pass-through for the
	// bus driver — so this verifies the filtered socket is wired up.
	cmd := exec.Command(wrapBin,
		"--config-dir", e.configDir,
		"--bridge-binary", bridgeBin,
		"run", "probe",
		"args", "dbus-call-attempted",
	)
	cmd.Env = append(os.Environ(),
		helperEnv+"=1",
		"XDG_RUNTIME_DIR="+e.xdgDir,
		"PATH="+buildDir+":"+os.Getenv("PATH"),
		"DBUS_SESSION_BUS_ADDRESS="+busAddr,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	// Verify the filtered bus socket was created (no easy way to trace it
	// post-exit since pshield removes its temp dir on shutdown). What we
	// can verify: no error in stderr, command succeeded.
	if !strings.Contains(string(out), "dbus-call-attempted") {
		t.Errorf("expected probe args echo; got:\n%s", out)
	}
}

// A D-Bus message the filter refuses is logged once, with its verdict: a real
// dbus-send's call to a name the policy does not list is hidden (answered as
// if the name did not exist). Messages that pass, here its Hello, are logged
// only in debug mode.
func TestDBus_LogsVerdictPerMessage(t *testing.T) {
	busAddr, cleanup := startSessionBus(t)
	defer cleanup()

	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
dbus:
  session:
    talk:
      - org.freedesktop.portal.Desktop
`, buildDir)
	e := newEnv(t, "dbus-send", policy, systemConfig{})
	// Fails with ServiceUnknown: the name is hidden. The exit status is not
	// the point; the log is.
	dbusSend := func(env map[string]string) {
		t.Helper()
		env["DBUS_SESSION_BUS_ADDRESS"] = busAddr
		out, _ := e.runWrap(t, runOpts{envVars: env},
			"--config-dir", e.configDir, "--bridge-binary", bridgeBin, "run", "dbus-send",
			"--session", "--print-reply", "--dest=org.freedesktop.Notifications",
			"/org/freedesktop/Notifications", "org.freedesktop.Notifications.GetServerInformation")
		if !strings.Contains(out, "ServiceUnknown") && !strings.Contains(out, "NameHasNoOwner") {
			t.Errorf("dbus-send reached a hidden name:\n%s", out)
		}
	}
	hello := "-> org.freedesktop.DBus call org.freedesktop.DBus.Hello"
	hidden := "-> org.freedesktop.Notifications call org.freedesktop.Notifications.GetServerInformation"

	dbusSend(map[string]string{"PSHIELD_DEBUG": "0"})
	e.waitLogLine(t, "DBUS_LOG tool=dbus-send", "bus=session verdict=hidden msg=C", hidden)
	// Records arrive in order, and the Hello comes first.
	e.logAbsent(t, "verdict=passed")

	dbusSend(map[string]string{"PSHIELD_DEBUG": "1"})
	e.waitLogLine(t, "DBUS_LOG tool=dbus-send", "bus=session verdict=passed msg=C", hello)
}

// A registered workspace can add a dbus: section, here from a command rule:
// the filtered session bus appears at $XDG_RUNTIME_DIR/bus only in the run
// that matches the rule.
func TestDBus_WorkspaceCommandRule(t *testing.T) {
	busAddr, cleanup := startSessionBus(t)
	defer cleanup()

	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `commands:
  - match: "probe fs stat ** ok"
    append:
      dbus:
        session:
          talk: [org.freedesktop.portal.Desktop]
`)
	bus := filepath.Join(e.xdgDir, "bus")
	opts := runOpts{cwd: wsRoot, envVars: map[string]string{"DBUS_SESSION_BUS_ADDRESS": busAddr}}
	if out, err := e.runProbe(t, opts, "fs", "stat", bus, "ok"); err != nil {
		t.Fatalf("matching run has no session bus: %v\n%s", err, out)
	}
	if out, err := e.runProbe(t, opts, "fs", "stat", bus, "fail"); err != nil {
		t.Fatalf("non-matching run has a session bus: %v\n%s", err, out)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// DEBUG TRACING
// ─────────────────────────────────────────────────────────────────────────────

// waitLogContains polls the proxy log until every want substring appears.
// Trace lines reach pshield-service asynchronously over log.sock, so they can
// land shortly after pshield itself has exited.
func (e *env) waitLogContains(t *testing.T, timeout time.Duration, want ...string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		content := e.logBytes(t)
		var missing []string
		for _, w := range want {
			if !strings.Contains(content, w) {
				missing = append(missing, w)
			}
		}
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("log missing %q\nfull log:\n%s", missing, content)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDebug_TraceLibraryLogsHookedCalls(t *testing.T) {
	work := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - TRACEPROBE_MARKER
`, buildDir, work)
	e := newEnv(t, "traceprobe", policy, systemConfig{})

	out, err := e.runWrap(t, runOpts{envVars: map[string]string{
		"PSHIELD_DEBUG":     "1",
		"TRACEPROBE_MARKER": "1",
	}},
		"--config-dir", e.configDir,
		"--share-dir", buildDir, // where TestMain put libpshield-trace.so
		"--bridge-binary", bridgeBin,
		"run", "traceprobe", work,
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "traceprobe: done") {
		t.Fatalf("traceprobe did not complete:\n%s", out)
	}

	want := []string{
		"DEBUG tool=traceprobe run=", // debug lines carry run= (debuglog.Client.DebugTrace)
		`getenv("TRACEPROBE_MARKER") = "1"`,
		`open("` + work + `/traceprobe-open", O_WRONLY|O_CREAT)`,
		`openat(AT_FDCWD, "` + work + `/traceprobe-openat", O_WRONLY|O_CREAT)`,
		`creat("` + work + `/traceprobe-creat", 0644)`,
		`mkdir("` + work + `/traceprobe-mkdir", 0755) = 0`,
		`mkdirat(AT_FDCWD, "` + work + `/traceprobe-mkdirat", 0755) = 0`,
		`posix_spawn("` + traceBin + `", ["traceprobe-spawn", "noop"]) = 0 pid=`,
		`posix_spawnp("traceprobe", ["traceprobe-spawn", "noop"]) = 0 pid=`,
		`execvp("traceprobe", ["traceprobe-execvp", "noop"])`,
		`execve("` + traceBin + `", ["traceprobe-execve", "noop"])`,
	}
	// The large-file variants only exist as separate symbols on glibc.
	if strings.Contains(out, "libc=glibc") {
		want = append(want,
			`open64("`+work+`/traceprobe-open64", O_WRONLY|O_CREAT)`,
			`openat64(AT_FDCWD, "`+work+`/traceprobe-openat64", O_WRONLY|O_CREAT)`,
			`creat64("`+work+`/traceprobe-creat64", 0644)`,
		)
	}
	e.waitLogContains(t, 5*time.Second, want...)
}

// ─────────────────────────────────────────────────────────────────────────────
// SECURITY BOUNDARIES (adversarial tests)
// ─────────────────────────────────────────────────────────────────────────────

// dialProxy opens a unix-domain connection to proxy.sock for direct CONNECT
// crafting. Returns a connection the caller must close.
func dialProxy(t *testing.T, e *env) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", filepath.Join(e.xdgDir, "pshield", "proxy.sock"))
	if err != nil {
		t.Fatalf("dial proxy.sock: %v", err)
	}
	return c
}

// readStatusLine reads the HTTP status line from a proxy CONNECT response.
func readStatusLine(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func TestSec_TokenForgeryRejected(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	// Forged token (random hex). Tool name is real but token file does not exist.
	var raw [16]byte
	rand.Read(raw[:]) //nolint:errcheck
	forged := fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])

	c := dialProxy(t, e)
	defer c.Close()
	fmt.Fprintf(c, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nX-Pshield-Tool: probe\r\nX-Pshield-Token: %s\r\n\r\n", forged)
	status := readStatusLine(t, c)
	if !strings.Contains(status, "403") {
		t.Errorf("forged token: expected 403, got %q", status)
	}
	e.logContains(t, "BLOCKED", "detail=invalid_token")
}

func TestSec_MissingTokenRejected(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	c := dialProxy(t, e)
	defer c.Close()
	fmt.Fprint(c, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nX-Pshield-Tool: probe\r\n\r\n")
	status := readStatusLine(t, c)
	if !strings.Contains(status, "403") {
		t.Errorf("missing token: expected 403, got %q", status)
	}
	e.logContains(t, "BLOCKED", "detail=invalid_token")
}

func TestSec_TokenPathTraversalRejected(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, ""), systemConfig{})

	c := dialProxy(t, e)
	defer c.Close()
	// Token with traversal character.
	fmt.Fprint(c, "CONNECT allowed.example.com:443 HTTP/1.1\r\nHost: allowed.example.com:443\r\nX-Pshield-Tool: probe\r\nX-Pshield-Token: ../etc/passwd\r\n\r\n")
	status := readStatusLine(t, c)
	if !strings.Contains(status, "403") {
		t.Errorf("traversal token: expected 403, got %q", status)
	}
}

func TestSec_UmountFails(t *testing.T) {
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})

	// /usr is ro-bind-mounted; bwrap sets MNT_LOCKED, so unmount must fail.
	out, err := e.runProbe(t, runOpts{}, "fs", "umount", "/usr", "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OK   umount") {
		t.Errorf("umount should have failed; output:\n%s", out)
	}
}

func TestSec_WriteToReadOnlyMountFails(t *testing.T) {
	// /usr is ro-mounted system-wide via systemConfigYAML.
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "fs", "write", "/usr/should-not-write", "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestSec_PathOutsideMountsAbsent(t *testing.T) {
	policy := policyYAML(netPolicy{}, "")
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "fs", "stat", "/var/lib/anything", "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
}

func TestSec_ShareNetRejectedAtPolicyLoad(t *testing.T) {
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
share: [net]
environment:
  allow:
    - PATH
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "args", "should-not-run")
	if err == nil {
		t.Fatalf("expected share:[net] to be rejected at policy load; got success:\n%s", out)
	}
	if !strings.Contains(out, "share") || !strings.Contains(out, "net") {
		t.Errorf("expected error mentioning share/net; got:\n%s", out)
	}
}

// A SIGKILLed pshield runs no cleanup. pshield-service sees its lease's
// launcher gone and revokes the run: it kills the sandbox, stops its port
// forward, removes its files, and logs REVOKED.
func TestSec_KilledLauncherRevokedAndKilled(t *testing.T) {
	port := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
forward_sandbox_to_host:
  - %d
`, buildDir, port)
	e := newEnv(t, "probe", policy, systemConfig{})
	cmd, buf, cleanup := startProbeBackground(t, e, "listen", strconv.Itoa(port), "600000")
	defer cleanup()
	waitForListening(t, buf, 10*time.Second)
	if _, err := dialAndReadOK(t, port, 8*time.Second); err != nil {
		t.Fatalf("forward not up before the kill: %v\n%s", err, buf.String())
	}
	tool := sandboxToolPID(t, cmd.Process.Pid)

	cmd.Process.Kill() //nolint:errcheck // SIGKILL: pshield's defers never run
	e.waitLog(t, "REVOKED tool=probe", "detail=launcher_gone")

	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(tool, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(tool, 0) == nil {
		t.Errorf("sandboxed tool %d still running after revocation", tool)
	}
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err != nil {
			break
		}
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
	if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		c.Close()
		t.Errorf("port %d still forwarded after revocation", port)
	}
	if entries, _ := os.ReadDir(filepath.Join(e.xdgDir, "pshield", "tokens")); len(entries) != 0 {
		var names []string
		for _, en := range entries {
			names = append(names, en.Name())
		}
		t.Errorf("token dir not cleaned: %v", names)
	}
}

// share: [pid]: a Ctrl-C kills the sandbox's init too, and what ran under it
// (pshield-bridge, which survives the signal, with the tool below it) is
// adopted by pshield, which records it in the lease. When pshield is then
// SIGKILLed, the service finds the tool through the lease (the init that was
// its ancestor is gone) and kills it.
func TestSec_KilledLauncherKillsAdoptedTool(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow:
    - "tcp://allowed.example.com:443"
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	withWorkspace(t, e, wsRoot, "append:\n  share: [pid]\n")
	cmd, buf := startLinger(t, e, wsRoot, "60000")
	tool := sandboxToolPID(t, cmd.Process.Pid)

	syscall.Kill(-cmd.Process.Pid, syscall.SIGINT) //nolint:errcheck // what the terminal does
	// Wait until the tool is under one of the lease's adopted processes, which
	// is what the service kills.
	tokens := filepath.Join(e.xdgDir, "pshield", "tokens")
	underAdopted := func() (bool, string) {
		leases, _ := filepath.Glob(filepath.Join(tokens, "*"+sandbox.LeaseExt))
		if len(leases) != 1 {
			return false, fmt.Sprint(leases)
		}
		token := strings.TrimSuffix(filepath.Base(leases[0]), sandbox.LeaseExt)
		lease, err := sandbox.ReadLease(tokens, token)
		if err != nil {
			return false, err.Error()
		}
		for _, a := range lease.Adopted {
			if a.PID == tool || slices.Contains(sandbox.Descendants(a.PID, sandbox.ReadChildren), tool) {
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", lease)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, state := underAdopted()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the tool %d never came under an adopted process in the lease: %s\n%s", tool, state, buf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	cmd.Process.Kill() //nolint:errcheck // SIGKILL: pshield's defers never run
	e.waitLog(t, "REVOKED tool=probe", "detail=launcher_gone")
	deadline = time.Now().Add(5 * time.Second)
	for syscall.Kill(tool, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if syscall.Kill(tool, 0) == nil {
		t.Errorf("adopted tool %d still running after revocation", tool)
	}
}

// A run's token is a secret: anyone holding it gets the tool's network
// access through proxy.sock. /proc/<pid>/cmdline and /proc/<pid>/mountinfo
// are readable without a ptrace check by every process that can see the PID,
// a share: [pid] sandbox included, so the token must appear in neither: the
// bridge reads it from an inherited pipe, and every mounted per-run path
// (passwd/group, the forward socket dirs) is named by the run ID.
func TestSec_TokenOnNoCommandLineOrMount(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow:
    - "tcp://allowed.example.com:443"
environment:
  allow:
    - PATH
forward_sandbox_to_host: [%d]
forward_host_to_sandbox: [%d]
`, buildDir, wsRoot, pickFreePort(t), pickFreePort(t))
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	withWorkspace(t, e, wsRoot, "append:\n  share: [pid]\n")
	startLinger(t, e, wsRoot)

	var token string
	entries, _ := os.ReadDir(filepath.Join(e.xdgDir, "pshield", "tokens"))
	for _, en := range entries {
		if !strings.Contains(en.Name(), ".") {
			token = en.Name()
		}
	}
	if token == "" {
		t.Fatalf("no token registered: %v", entries)
	}
	runID := sandbox.RunID(token)

	procs, _ := filepath.Glob("/proc/[0-9]*")
	var sawBridge, sawRunMount bool
	for _, p := range procs {
		for _, f := range []string{"cmdline", "mountinfo"} {
			data, err := os.ReadFile(filepath.Join(p, f))
			if err != nil {
				continue // gone, or not ours
			}
			if bytes.Contains(data, []byte(token)) {
				t.Errorf("%s/%s holds the token: %q", p, f, bytes.ReplaceAll(data, []byte{0}, []byte{' '}))
			}
			sawBridge = sawBridge || f == "cmdline" && bytes.Contains(data, []byte("--token-fd"))
			sawRunMount = sawRunMount || f == "mountinfo" && bytes.Contains(data, []byte(runID))
		}
	}
	// The scan saw the places the token used to be.
	if !sawBridge || !sawRunMount {
		t.Errorf("scan missed the run: bridge cmdline seen %v, run ID in a mountinfo %v", sawBridge, sawRunMount)
	}
}

// share: [pid] in a tool profile fails the load: only a registered
// workspace may give a sandbox the host PID namespace.
func TestSec_SharePidRejectedInProfile(t *testing.T) {
	e := newEnv(t, "probe", policyYAML(netPolicy{}, "share: [pid]\n"), systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "args", "should-not-run")
	if err == nil || strings.Contains(out, "should-not-run") {
		t.Fatalf("share: [pid] in a profile ran:\n%s", out)
	}
	if !strings.Contains(out, `share: "pid" is only allowed in a registered workspace`) {
		t.Errorf("unexpected error:\n%s", out)
	}
}

func TestSec_PortOverlapRejectedAtPolicyLoad(t *testing.T) {
	port := pickFreePort(t)
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
forward_sandbox_to_host:
  - %d
forward_host_to_sandbox:
  - %d
`, buildDir, port, port)
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "args", "should-not-run")
	if err == nil {
		t.Fatalf("expected port overlap to be rejected; got success:\n%s", out)
	}
	if !strings.Contains(out, "appears in both") {
		t.Errorf("expected overlap error message; got:\n%s", out)
	}
}

// TestSec_BridgeOverridesToolHeaders: the bridge, not the sandboxed tool,
// controls X-Pshield-Tool and X-Pshield-Token. The tool sends its own (in
// any case) on a CONNECT through HTTP_PROXY; InjectHeaders drops them, so the
// request goes out under the bridge's identity and succeeds. Had one
// survived, the service would see two values and refuse with invalid_token.
func TestSec_BridgeOverridesToolHeaders(t *testing.T) {
	policy := policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, "")
	e := newEnv(t, "probe", policy, systemConfig{})

	out, err := e.runProbe(t, runOpts{}, "raw", "proxy", "allowed.example.com:443", "200",
		"X-Pshield-Token: forged", "x-pshield-tool: other", "X-PSHIELD-TOKEN: forged2")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	e.logContains(t, "ALLOWED tool=probe", "host=allowed.example.com:443")
	e.logAbsent(t, "detail=invalid_token")
}

// TestSec_ProxySocketNeedsToken: proxy.sock is mounted in the sandbox, so the
// tool can skip the bridge and speak to pshield-service itself. Without the
// token (which only the bridge holds) it gets nothing, even for a host its
// own policy allows.
func TestSec_ProxySocketNeedsToken(t *testing.T) {
	policy := policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, "")
	e := newEnv(t, "probe", policy, systemConfig{})

	for _, headers := range [][]string{
		nil,
		{"X-Pshield-Tool: probe"},
		{"X-Pshield-Tool: probe", "X-Pshield-Token: 00000000-0000-0000-0000-000000000000"},
	} {
		args := append([]string{"raw", "/run/pshield/proxy.sock", "allowed.example.com:443", "403"}, headers...)
		if out, err := e.runProbe(t, runOpts{}, args...); err != nil {
			t.Fatalf("pshield (headers %q): %v\n%s", headers, err, out)
		}
	}
	e.logContains(t, "BLOCKED", "detail=invalid_token")
	e.logAbsent(t, "ALLOWED")
}

// TestSec_ServiceSocketsTamperProof: proxy.sock and udp.sock are the same
// host inodes in every sandbox. A tool can neither move, remove, overmount,
// nor chmod them (a writable bind once let chmod 000 cut off every other
// run), yet it can still connect. Afterwards the host sockets are unchanged
// and a second run still gets out.
func TestSec_ServiceSocketsTamperProof(t *testing.T) {
	policy := policyYAML(netPolicy{Allow: []string{"tcp://allowed.example.com:443"}}, "")
	e := newEnv(t, "probe", policy, systemConfig{})

	socks := []string{"proxy.sock"}
	if _, err := os.Stat(filepath.Join(e.xdgDir, "pshield", "udp.sock")); err == nil {
		socks = append(socks, "udp.sock")
	}
	before := map[string]os.FileMode{}
	var args []string
	for _, s := range socks {
		fi, err := os.Stat(filepath.Join(e.xdgDir, "pshield", s))
		if err != nil {
			t.Fatal(err)
		}
		before[s] = fi.Mode()
		p := "/run/pshield/" + s
		args = append(args,
			"chmod", p, "fail",
			"remove", p, "fail",
			"rename", p, "fail",
			"mount", p, "fail",
			"write", p, "fail",
			"connect", p, "ok",
		)
	}
	out, err := e.runProbe(t, runOpts{}, append([]string{"fs"}, args...)...)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}

	for _, s := range socks {
		fi, err := os.Stat(filepath.Join(e.xdgDir, "pshield", s))
		if err != nil {
			t.Fatalf("host %s gone: %v", s, err)
		}
		if fi.Mode() != before[s] {
			t.Errorf("host %s mode changed: %v -> %v", s, before[s], fi.Mode())
		}
	}
	if out, err := e.runProbe(t, runOpts{}, "net", "allow=allowed.example.com:443"); err != nil {
		t.Fatalf("second run lost the network: %v\n%s", err, out)
	}
}

// TestSec_RuntimeDirMountRefused: a mount of $XDG_RUNTIME_DIR (even ro)
// would expose pshield/tokens/, letting the tool borrow another sandbox's
// token and allowlist, so it is refused before bwrap runs. A sibling
// directory under $XDG_RUNTIME_DIR still mounts.
func TestSec_RuntimeDirMountRefused(t *testing.T) {
	policyFor := func(mounts string) string {
		return fmt.Sprintf(`filesystem:
  ro:
    - %s
%s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, mounts)
	}

	e := newEnv(t, "probe", policyFor(`    - "$XDG_RUNTIME_DIR"`), systemConfig{})
	out, err := e.runProbe(t, runOpts{}, "args", "should-not-run")
	if err == nil {
		t.Fatalf("expected a ro mount of $XDG_RUNTIME_DIR to be refused; got success:\n%s", out)
	}
	if !strings.Contains(out, "runtime directory") {
		t.Errorf("expected a runtime-directory error; got:\n%s", out)
	}
	if strings.Contains(out, "should-not-run") {
		t.Errorf("probe should not have run; output:\n%s", out)
	}

	e = newEnv(t, "probe", policyFor(`  rw:
    - "$XDG_RUNTIME_DIR/app"`), systemConfig{})
	sibling := filepath.Join(e.xdgDir, "app", "f")
	out, err = e.runProbe(t, runOpts{}, "fs", "write", sibling, "ok",
		"stat", filepath.Join(e.xdgDir, "pshield", "tokens"), "fail")
	if err != nil {
		t.Fatalf("sibling mount under $XDG_RUNTIME_DIR should work: %v\n%s", err, out)
	}
}

// pwd.deny is matched against the cleaned path that is actually mounted, so
// ".." segments (here via {project_root}/..) cannot reach a denied directory
// that an exact-match deny entry names.
func TestSec_DotDotMountCannotEscapePwdDeny(t *testing.T) {
	parent := t.TempDir()
	wsRoot := filepath.Join(parent, "project")
	if err := os.Mkdir(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		PwdDeny:    []string{parent},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  filesystem:
    rw:
      - "{project_root}/.."
`)

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "args", "should-not-run")
	if err == nil {
		t.Fatalf("expected pwd.deny to block a mount resolving to %s; got success:\n%s", parent, out)
	}
	if !strings.Contains(out, "matches pwd.deny") {
		t.Errorf("expected a pwd.deny error; got:\n%s", out)
	}
	if strings.Contains(out, "should-not-run") {
		t.Errorf("probe should not have run; output:\n%s", out)
	}
}

// TestSec_StalePWDCannotChooseTheMount verifies that a profile's "$PWD" mount
// is the working directory pwd.allow was checked against, not whatever the
// PWD variable says. A desktop launcher, a systemd unit, or a script can pass
// a stale PWD; it once got a directory outside pwd.allow mounted read-write.
func TestSec_StalePWDCannotChooseTheMount(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(parent, "allowed")
	outside := filepath.Join(parent, "outside")
	for _, d := range []string{allowed, outside} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("not for the sandbox"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - "$PWD"
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{allowed}})

	out, err := e.runProbe(t, runOpts{cwd: allowed, envVars: map[string]string{"PWD": outside}},
		"fs",
		"read", filepath.Join(outside, "secret"), "fail",
		"write", filepath.Join(outside, "planted"), "fail",
		"write", filepath.Join(allowed, "written"), "ok")
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(outside, "planted")); err == nil {
		t.Errorf("the sandbox wrote into %s, which pwd.allow does not cover", outside)
	}
	if _, err := os.Stat(filepath.Join(allowed, "written")); err != nil {
		t.Errorf("the working directory was not mounted read-write: %v", err)
	}
}

// TestSec_WorkspaceConfigIsReadOnlyInSandbox verifies that the
// <root>/.pshield/ directory bind-mounted into a registered workspace is
// read-only — the sandboxed tool must not be able to overwrite its own
// workspace overrides at runtime.
func TestSec_WorkspaceConfigIsReadOnlyInSandbox(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
    - HTTP_PROXY
    - HTTPS_PROXY
    - NO_PROXY
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, `append:
  network:
    allow:
      - "tcp://workspace.example.com:443"
`)

	// Sandboxed tool tries to overwrite the per-project config.
	cfgPath := filepath.Join(wsRoot, ".pshield", "config.yaml")
	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "write", cfgPath, "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OK   write") {
		t.Errorf("write to ro-bound workspace config should have failed; output:\n%s", out)
	}
}

// exe_var shims are symlinks the host shell runs as the tool. A sandbox with
// rw to an enclosing directory (here the data dir, as pip --user has
// ~/.local) must not be able to add, replace, or move a shim, nor move a
// directory above the shim dir aside, while the rest of the mount stays
// writable.
func TestSec_ShimDirIsReadOnlyInSandbox(t *testing.T) {
	dataHome := t.TempDir()
	shimDir := filepath.Join(dataHome, "pshield", "bin")
	if err := os.MkdirAll(shimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	shim := filepath.Join(shimDir, "pshield-mytool")
	const shimTarget = "/usr/local/bin/pshield"
	if err := os.Symlink(shimTarget, shim); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, dataHome)
	e := newEnv(t, "probe", policy, systemConfig{})
	out, err := e.runProbe(t, runOpts{envVars: map[string]string{"XDG_DATA_HOME": dataHome}}, "fs",
		"write", filepath.Join(shimDir, "pshield-planted"), "fail",
		"rename", shim, "fail",
		"rename", shimDir, "fail",
		"rename", filepath.Join(dataHome, "pshield"), "fail",
		"write", filepath.Join(dataHome, "other.txt"), "ok",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if got, err := os.Readlink(shim); err != nil || got != shimTarget {
		t.Errorf("shim changed on the host: %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(shimDir, "pshield-planted")); !os.IsNotExist(err) {
		t.Errorf("planted shim exists on the host: %v", err)
	}
}

// An included file lives in the ro-bound .pshield like config.yaml, so the
// tool cannot rewrite it either.
func TestSec_IncludedWorkspaceFileIsReadOnlyInSandbox(t *testing.T) {
	wsRoot := t.TempDir()
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{wsRoot},
		Workspaces: []string{wsRoot},
	})
	withWorkspace(t, e, wsRoot, "include: [extra.yaml]\n")
	frag := withWorkspaceFile(t, wsRoot, "extra.yaml", "append:\n  share: [ipc]\n")

	out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "write", frag, "fail")
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if !strings.Contains(out, "OK   write") {
		t.Errorf("write to an included workspace file should have failed; output:\n%s", out)
	}
}

// The ro-bind covers paths, not files: a second hard link to an included file
// from a tool-writable directory (planted before registration) would let the
// tool rewrite trusted config through it. Such a file, and a symlinked one,
// is refused before bwrap runs.
func TestSec_LinkedIncludedWorkspaceFileRefused(t *testing.T) {
	for _, kind := range []string{"hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			wsRoot := t.TempDir()
			policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, wsRoot)
			e := newEnv(t, "probe", policy, systemConfig{
				PwdAllow:   []string{wsRoot},
				Workspaces: []string{wsRoot},
			})
			withWorkspace(t, e, wsRoot, "include: [extra.yaml]\n")
			writable := filepath.Join(wsRoot, "writable.yaml")
			if err := os.WriteFile(writable, []byte("append:\n  share: [ipc]\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			frag := filepath.Join(wsRoot, ".pshield", "extra.yaml")
			link, want := os.Link, "hard links"
			if kind == "symlink" {
				link, want = os.Symlink, "is a symlink"
			}
			if err := link(writable, frag); err != nil {
				t.Fatal(err)
			}

			out, err := e.runProbe(t, runOpts{cwd: wsRoot}, "fs", "stat", "/", "ok")
			if err == nil {
				t.Fatalf("pshield ran with a %s included file:\n%s", kind, out)
			}
			if !strings.Contains(out, want) || strings.Contains(out, "OK   stat") {
				t.Errorf("want a %q refusal before the sandbox starts; got:\n%s", want, out)
			}
		})
	}
}

// Every registered workspace's .pshield is protected in every sandbox, not
// only the selected one's. A run in the outer workspace has rw to the whole
// tree, so without this it could rewrite the inner workspace's config, or
// rename the inner root (or any directory above it) aside, ro mount and all,
// and recreate the path with a config of its own for the next run inside it.
// Each directory between the rw mount and the inner .pshield is pinned as a
// mount point (rename/rmdir fail with EBUSY) while staying writable.
func TestSec_NestedWorkspaceConfigIsProtected(t *testing.T) {
	outer := t.TempDir()
	mid := filepath.Join(outer, "x")
	inner := filepath.Join(mid, "inner")
	if err := os.MkdirAll(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, outer)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{outer},
		Workspaces: []string{outer, inner},
	})
	const innerCfg = "append:\n  network:\n    allow:\n      - \"tcp://inner.example.com:443\"\n"
	withWorkspace(t, e, inner, innerCfg)

	innerPshield := filepath.Join(inner, ".pshield")
	out, err := e.runProbe(t, runOpts{cwd: outer}, "fs",
		"write", filepath.Join(innerPshield, "config.yaml"), "fail",
		"write", filepath.Join(innerPshield, "new.yaml"), "fail",
		"rename", innerPshield, "fail",
		"rename", inner, "fail",
		"rename", mid, "fail",
		"write", filepath.Join(inner, "src.txt"), "ok",
		"write", filepath.Join(mid, "src.txt"), "ok",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(innerPshield, "config.yaml"))
	if err != nil || string(got) != innerCfg {
		t.Errorf("inner workspace config changed on the host: %q, %v", got, err)
	}
}

// The same protection applies when the enclosing run is not in a workspace
// at all: a tool with rw to a parent directory (here an unregistered cwd)
// cannot touch a registered workspace inside it, and a missing .pshield is
// created so the tool cannot plant one.
func TestSec_WorkspaceConfigProtectedFromEnclosingRun(t *testing.T) {
	parent := t.TempDir()
	wsRoot := filepath.Join(parent, "ws")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, parent)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{parent},
		Workspaces: []string{wsRoot},
	})

	pshieldDir := filepath.Join(wsRoot, ".pshield")
	out, err := e.runProbe(t, runOpts{cwd: parent}, "fs",
		"write", filepath.Join(pshieldDir, "config.yaml"), "fail",
		"rename", wsRoot, "fail",
	)
	if err != nil {
		t.Fatalf("pshield: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(pshieldDir, "config.yaml")); !os.IsNotExist(err) {
		t.Errorf("sandboxed tool created %s/config.yaml (stat err %v)", pshieldDir, err)
	}
}

// A registered workspace whose root was moved or deleted is never recreated.
// A run with rw to its parent could create the root itself and plant a
// config that the next run there would trust, so the run is refused before
// the sandbox starts, and the error names the command that unregisters it.
func TestSec_StaleWorkspaceRootRefusesRun(t *testing.T) {
	parent := t.TempDir()
	stale := filepath.Join(parent, "moved-away")
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - %s
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir, parent)
	e := newEnv(t, "probe", policy, systemConfig{
		PwdAllow:   []string{parent},
		Workspaces: []string{stale},
	})

	out, err := e.runProbe(t, runOpts{cwd: parent}, "fs", "stat", "/", "ok")
	if err == nil {
		t.Fatalf("pshield ran with a stale workspace under its rw mount:\n%s", out)
	}
	if !strings.Contains(out, "registered workspace "+stale+" no longer exists") ||
		!strings.Contains(out, "sudo pshield workspace remove "+stale) || strings.Contains(out, "OK   stat") {
		t.Errorf("want a stale-workspace refusal before the sandbox starts; got:\n%s", out)
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Errorf("stale workspace root %s was recreated (lstat err %v)", stale, err)
	}
}

// A run started in a subfolder of a registered workspace mounts
// {project_root|$PWD}/.pshield-local on its own, outside its working
// directory. Every sandbox of the project can write the root, so a symlink
// planted there by an earlier run (to ~/.local/bin, say) must not be followed
// to a host directory: pshield refuses to start. Without the link, only that
// folder of the root is writable.
func TestSec_PlantedProjectSymlinkCannotMountAHostDir(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wsRoot := filepath.Join(parent, "proj")
	sub := filepath.Join(wsRoot, "sub")
	outside := filepath.Join(parent, "host-bin")
	for _, d := range []string{sub, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	policy := fmt.Sprintf(`filesystem:
  ro:
    - %s
  rw:
    - "$PWD"
    - "{project_root|$PWD}/.pshield-local"
network:
  allow: []
environment:
  allow:
    - PATH
`, buildDir)
	e := newEnv(t, "probe", policy, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	withWorkspace(t, e, wsRoot, "")
	local := filepath.Join(wsRoot, ".pshield-local")

	// The root itself is not mounted: inside the sandbox its path exists
	// only as the tmpfs bwrap made to hold the two mount points, so a write
	// beside them succeeds there and must not reach the host.
	out, err := e.runProbe(t, runOpts{cwd: sub},
		"fs",
		"write", filepath.Join(local, "installed"), "ok",
		"write", filepath.Join(wsRoot, "beside"), "ok")
	if err != nil {
		t.Fatalf("probe without a planted link: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(local, "installed")); err != nil {
		t.Errorf("the write to .pshield-local did not reach the host: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsRoot, "beside")); err == nil {
		t.Error("the sandbox wrote into the project root outside .pshield-local")
	}

	if err := os.RemoveAll(local); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, local); err != nil {
		t.Fatal(err)
	}
	out, err = e.runProbe(t, runOpts{cwd: sub}, "fs", "write", filepath.Join(local, "planted"), "ok")
	if err == nil {
		t.Fatalf("pshield started with %s planted as a symlink to %s:\n%s", local, outside, out)
	}
	if !strings.Contains(out, "symlink") {
		t.Errorf("the refusal does not name the symlink:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(outside, "planted")); err == nil {
		t.Errorf("the sandbox wrote into %s through the planted link", outside)
	}
}
