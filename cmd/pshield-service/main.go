// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// pshield-service is a systemd user service that sits outside every bwrap sandbox.
//
// It receives HTTP CONNECT requests forwarded by pshield-bridge over a unix
// socket, validates per-invocation tokens, enforces per-tool hostname
// allowlists, and tunnels permitted connections through the configured upstream
// proxy. The upstream may be SOCKS5 (--socks / proxy.socks5_proxy) or HTTP
// CONNECT (--http / proxy.http_proxy); the two are mutually exclusive, and when
// neither is set permitted targets are dialled directly.
//
// It also drives the two forwarders declared in tool YAML:
//
//   - forward_sandbox_to_host: listen on the listed ports on the host's
//     127.0.0.1 and relay each accepted connection through a unix socket
//     to pshield-bridge, which then dials the same port inside the
//     sandbox where the sandboxed tool is listening. Implemented by
//     sandboxToHostManager. The host listeners stay up for the
//     registration's lifetime; if the in-sandbox app is not yet listening
//     when a host client connects, the inner dial fast-fails and the
//     client retries.
//
//   - forward_host_to_sandbox: listen on a unix socket so pshield-bridge
//     can relay any connection the sandboxed tool makes to its own
//     127.0.0.1:<port>; on accept, dial 127.0.0.1:<port> on the host
//     (only if <port> is in the registered allowlist). Implemented by
//     hostToSandboxManager. The unix-socket listener stays up for the
//     registration's lifetime; if the host service on <port> is down or
//     restarting when the sandbox connects, the inner dial fast-fails and
//     the sandbox retries — listeners are never torn down to track the
//     host service's state.
//
// Both managers poll tokenDir for registration files (.sandbox_to_host /
// .host_to_sandbox) so they can start and stop listeners as tools come and
// go without restarting the service.
//
// Usage, as systemd/pshield-service.service runs it (decisions go to stdout,
// which systemd sends to the journal):
//
//	pshield-service \
//	    --config-dir /etc/pshield \
//	    --share-dir  /usr/share/pshield \
//	    --socket     /run/user/1000/pshield/proxy.sock \
//	    --socks      socks5://proxy.corp:1080   # optional; or --http http://proxy.corp:3128
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zentic-software/pshield/internal/debuglog"
	"github.com/zentic-software/pshield/internal/httpproxy"
	"github.com/zentic-software/pshield/internal/paths"
	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/portfwd"
	"github.com/zentic-software/pshield/internal/proxy"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/socks5"
	"github.com/zentic-software/pshield/internal/udprelay"
	"github.com/zentic-software/pshield/internal/version"
)

func main() {
	configDir := flag.String("config-dir", paths.ConfigDir, "site config dir (root-owned); its tool files override share-dir's")
	shareDir := flag.String("share-dir", paths.ShareDir, "vendor policy dir; fallback when config-dir lacks a tool file")
	socketPath := flag.String("socket", "", "unix socket path to listen on (required)")
	logPath := flag.String("log", "", "path to proxy decision log (stdout if empty)")
	socksProxy := flag.String("socks", "", "upstream SOCKS5 proxy address (e.g. 127.0.0.1:1080); overrides config; mutually exclusive with --http")
	httpProxy := flag.String("http", "", "upstream HTTP (CONNECT) proxy address (e.g. 127.0.0.1:3128); overrides config; mutually exclusive with --socks")
	healthCheck := flag.Bool("health-check", false, "check if pshield-service is running then exit")
	flag.Parse()

	if *healthCheck {
		runHealthCheck(*socketPath)
		return
	}

	if *socketPath == "" {
		// Default to XDG_RUNTIME_DIR
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		*socketPath = filepath.Join(runtimeDir, "pshield", "proxy.sock")
	}

	tokenDir := filepath.Join(filepath.Dir(*socketPath), "tokens")

	logger := makeLogger(*logPath)

	if *socksProxy != "" && *httpProxy != "" {
		log.Fatal("pshield-service: --socks and --http are mutually exclusive")
	}

	if *socksProxy == "" && *httpProxy == "" {
		// Fallback 1: environment variables. ALL_PROXY is treated as a SOCKS proxy
		// too, never as an HTTP one.
		for _, env := range []string{"ALL_PROXY", "SOCKS_PROXY", "socks_proxy"} {
			if v := os.Getenv(env); v != "" {
				*socksProxy = v
				break
			}
		}
	}
	defaults, err := policy.LoadDefaults(*configDir)
	if err != nil {
		log.Fatalf("pshield-service: %v", err)
	}
	if defaults == nil {
		defaults = &policy.DefaultsConfig{}
	}

	// Fall back to config.yaml when no proxy was given on the flags/env.
	if *socksProxy == "" && *httpProxy == "" {
		*socksProxy = defaults.Proxy.Socks5Proxy
		*httpProxy = defaults.Proxy.HTTPProxy
	}

	// Decide the upstream dialer. socks5_proxy and http_proxy are mutually
	// exclusive (enforced at config load and on the flags); when both are
	// empty, no upstream proxy is used and targets are dialled directly.
	var upstreamProxy string
	var dial proxy.Dialer
	switch {
	case *socksProxy != "":
		upstreamProxy = stripScheme(*socksProxy)
		dial = socks5.Dial
		logger.Printf("pshield-service: upstream SOCKS5 proxy %s", upstreamProxy)
	case *httpProxy != "":
		upstreamProxy = stripScheme(*httpProxy)
		dial = httpproxy.Dial
		logger.Printf("pshield-service: upstream HTTP proxy %s", upstreamProxy)
	default:
		logger.Printf("pshield-service: no upstream proxy configured; dialling allowed targets directly")
	}

	handler := proxy.New(*configDir, *shareDir, tokenDir, upstreamProxy, defaults.Proxy.NoProxy, dial, logger)

	if err := os.MkdirAll(filepath.Dir(*socketPath), 0o700); err != nil {
		log.Fatalf("pshield-service: create socket dir: %v", err)
	}
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		log.Fatalf("pshield-service: create token dir: %v", err)
	}

	// Remove stale socket from a previous run
	os.Remove(*socketPath)

	ln, err := net.Listen("unix", *socketPath)
	if err != nil {
		log.Fatalf("pshield-service: listen %q: %v", *socketPath, err)
	}
	defer ln.Close()

	// Restrict socket access to the current user only
	if err := os.Chmod(*socketPath, 0o600); err != nil {
		log.Fatalf("pshield-service: chmod socket: %v", err)
	}

	logger.Printf("pshield-service %s: listening on %s", version.String(), *socketPath)

	// Start log ingestion socket — accepts real-time debug and D-Bus log
	// messages from pshield wrapper processes and writes them to the logger.
	runtimeDir := filepath.Dir(filepath.Dir(*socketPath))
	logSockPath := debuglog.SocketPath(runtimeDir)
	os.Remove(logSockPath) //nolint:errcheck
	logLn, logLnErr := net.Listen("unix", logSockPath)
	if logLnErr != nil {
		log.Printf("pshield-service: log socket listen %q: %v (real-time logging disabled)", logSockPath, logLnErr)
	} else {
		if err := os.Chmod(logSockPath, 0o600); err != nil {
			log.Printf("pshield-service: chmod log socket: %v", err)
		}
		go debuglog.Serve(logLn, logger)
		defer logLn.Close()
		logger.Printf("pshield-service: log socket on %s", logSockPath)
	}

	// UDP relay socket — SOCKS5 UDP associations from pshield-bridge, one
	// SOCK_SEQPACKET connection per association (package udprelay). Like
	// log.sock it is optional: without it the bridge refuses UDP ASSOCIATE.
	udpSockPath := filepath.Join(filepath.Dir(*socketPath), udprelay.SocketName)
	os.Remove(udpSockPath) //nolint:errcheck
	udpLn, udpLnErr := net.Listen("unixpacket", udpSockPath)
	if udpLnErr != nil {
		log.Printf("pshield-service: UDP relay socket listen %q: %v (UDP disabled)", udpSockPath, udpLnErr)
	} else {
		if err := os.Chmod(udpSockPath, 0o600); err != nil {
			log.Printf("pshield-service: chmod UDP relay socket: %v", err)
		}
		defer udpLn.Close()
		go func() {
			for {
				conn, err := udpLn.Accept()
				if err != nil {
					return
				}
				go handler.HandleUDP(conn)
			}
		}()
		logger.Printf("pshield-service: UDP relay socket on %s", udpSockPath)
	}

	// Reaper — revokes runs whose pshield died without cleaning up (a
	// SIGKILL runs no defers): kills the sandbox, closes its tunnels, and
	// removes its files, which also stops its port forwards below. Once now,
	// for runs left over from before this start, then every 500 ms.
	handler.Reap()
	go func() {
		for range time.Tick(500 * time.Millisecond) {
			handler.Reap()
		}
	}()

	// forward_sandbox_to_host driver — polls tokenDir for .sandbox_to_host
	// files and starts/stops host-side TCP listeners as tools come and go.
	sandboxToHostMgr := newSandboxToHostManager(tokenDir, logger)
	go sandboxToHostMgr.watch()
	defer sandboxToHostMgr.stopAll()

	// forward_host_to_sandbox driver — polls tokenDir for .host_to_sandbox
	// files and starts/stops unix-socket listeners that relay to host
	// 127.0.0.1 ports.
	hostToSandboxMgr := newHostToSandboxManager(tokenDir, logger)
	go hostToSandboxMgr.watch()
	defer hostToSandboxMgr.stopAll()

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("pshield-service: accept: %v", err)
			continue
		}
		go handler.Handle(conn)
	}
}

// stripScheme removes a leading URL scheme (e.g. socks5://, socks://, http://)
// so the upstream dialers receive a bare host:port.
func stripScheme(addr string) string {
	if i := strings.Index(addr, "://"); i >= 0 {
		return addr[i+3:]
	}
	return addr
}

func makeLogger(path string) *log.Logger {
	if path == "" {
		return log.New(os.Stdout, "", 0)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatalf("pshield-service: create log dir: %v", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		log.Fatalf("pshield-service: open log %q: %v", path, err)
	}
	return log.New(f, "", 0)
}

// runHealthCheck dials the proxy socket and exits 0 on success, 1 on failure.
func runHealthCheck(socketPath string) {
	if socketPath == "" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			runtimeDir = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		socketPath = filepath.Join(runtimeDir, "pshield", "proxy.sock")
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield-service: health check failed: %v\n", err)
		os.Exit(1)
	}
	conn.Close()
	fmt.Println("pshield-service: ok")
}

// ── forward_sandbox_to_host driver ──────────────────────────────────────────
//
// sandboxToHostManager watches tokenDir for .sandbox_to_host registration
// files. Each file lists the ports declared as forward_sandbox_to_host for
// one running tool plus the unix socket pshield-bridge listens on inside
// that tool's sandbox.
//
// For every registered port the manager listens on 127.0.0.1:<port> on the
// host; each accepted connection is relayed through the unix socket to the
// bridge, which dials the same port inside the sandbox where the sandboxed
// tool is listening.
//
// When the tool exits and its registration file disappears, all of its host
// listeners are closed.
//
// When two runs list the same port, the older registration gets it. The
// younger run never does, not even after the older one ends: the launcher
// warns it at start. Handing the port over would let one sandbox take
// another's host port (and the browser origin that goes with it) the moment
// the first run restarts. A port held by any other process is skipped the
// same way.

type sandboxToHostManager struct {
	tokenDir string
	logger   *log.Logger
	mu       sync.Mutex
	active   map[string]*sandboxToHostEntry // token -> entry
}

type sandboxToHostEntry struct {
	sockPath  string
	listeners map[int]net.Listener
}

func newSandboxToHostManager(tokenDir string, logger *log.Logger) *sandboxToHostManager {
	return &sandboxToHostManager{
		tokenDir: tokenDir,
		logger:   logger,
		active:   make(map[string]*sandboxToHostEntry),
	}
}

// watch polls tokenDir every 500ms.
func (m *sandboxToHostManager) watch() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		m.scan()
	}
}

func (m *sandboxToHostManager) scan() {
	runs, err := sandbox.ListSandboxToHost(m.tokenDir)
	if err != nil {
		return
	}

	currentTokens := make(map[string]bool, len(runs))
	for _, r := range runs {
		currentTokens[r.Token] = true
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Stop first, so a run that registers as another ends can bind its ports
	// in the same scan.
	for token := range m.active {
		if !currentTokens[token] {
			m.stopLocked(token)
		}
	}

	// Oldest first, so the run that registered first gets a shared port. A
	// file that could not be read this scan keeps its run as it is.
	for _, r := range runs {
		if _, exists := m.active[r.Token]; exists {
			continue
		}
		if r.Err != nil {
			m.logger.Printf("pshield-service: sandbox-to-host start run=%s: %v", sandbox.LogRunID(r.Token), r.Err)
			continue
		}
		m.start(r)
	}
}

// start opens a host listener for each port of a new registration. Must be
// called with m.mu held.
func (m *sandboxToHostManager) start(r sandbox.SandboxToHostRun) {
	entry := &sandboxToHostEntry{sockPath: r.SockPath, listeners: make(map[int]net.Listener)}
	m.active[r.Token] = entry
	seen := map[int]bool{}
	for _, port := range r.Ports {
		if !seen[port] {
			seen[port] = true
			m.bindLocked(r.Token, entry, port)
		}
	}
}

// bindLocked listens on 127.0.0.1:<port> for the run, or skips the port for
// the run's lifetime if the bind fails. Must be called with m.mu held.
func (m *sandboxToHostManager) bindLocked(token string, entry *sandboxToHostEntry, port int) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		m.logger.Printf("pshield-service: sandbox-to-host port %d for run=%s: %v (skipping)", port, sandbox.LogRunID(token), err)
		return
	}
	entry.listeners[port] = ln
	m.logger.Printf("pshield-service: sandbox-to-host listening on 127.0.0.1:%d → %s", port, entry.sockPath)
	go m.acceptLoop(ln, entry.sockPath, port)
}

func (m *sandboxToHostManager) acceptLoop(ln net.Listener, sockPath string, port int) {
	for {
		conn, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// EMFILE and the like: keep the listener serving. Returning
			// would leave the port bound with nothing accepting on it.
			m.logger.Printf("pshield-service: sandbox-to-host accept 127.0.0.1:%d: %v", port, err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go m.handleHostInbound(conn, sockPath, port)
	}
}

// handleHostInbound forwards a host-side connection to pshield-bridge over
// the sandbox-to-host unix socket, sending a PORT header so the bridge
// knows which in-sandbox port to dial.
func (m *sandboxToHostManager) handleHostInbound(conn net.Conn, sockPath string, port int) {
	defer conn.Close()

	// Dial the unix socket with retry — the bridge may still be starting
	// up when the registration file first appears.
	var bridgeConn net.Conn
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		bridgeConn, err = net.Dial("unix", sockPath)
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		m.logger.Printf("pshield-service: sandbox-to-host dial %s: %v", sockPath, err)
		return
	}
	defer bridgeConn.Close()

	if err := portfwd.WritePortHeader(bridgeConn, port); err != nil {
		m.logger.Printf("pshield-service: sandbox-to-host write header: %v", err)
		return
	}

	portfwd.Relay(conn, bridgeConn)
}

// stopLocked closes every listener registered for token. Must be called with
// m.mu held.
func (m *sandboxToHostManager) stopLocked(token string) {
	entry, ok := m.active[token]
	if !ok {
		return
	}
	for _, ln := range entry.listeners {
		ln.Close()
	}
	m.logger.Printf("pshield-service: sandbox-to-host stopped for run=%s", sandbox.LogRunID(token))
	delete(m.active, token)
}

// stopAll closes every sandbox-to-host listener.
func (m *sandboxToHostManager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for token := range m.active {
		m.stopLocked(token)
	}
}

// ── forward_host_to_sandbox driver ──────────────────────────────────────────
//
// hostToSandboxManager watches tokenDir for .host_to_sandbox registration
// files. Each file lists the ports declared as forward_host_to_sandbox for
// one running tool plus the unix socket the bridge will dial when the
// sandboxed tool connects to its own 127.0.0.1:<port>.
//
// For each registered tool the manager listens on that unix socket. On every
// connection it reads a PORT header from the bridge, validates the port
// against the tool's allowlist, and dials 127.0.0.1:<port> on the host.

type hostToSandboxManager struct {
	tokenDir string
	logger   *log.Logger
	mu       sync.Mutex
	active   map[string]*hostToSandboxEntry // token -> entry
}

type hostToSandboxEntry struct {
	listener net.Listener
	ports    []int // allowlist for incoming PORT headers
}

func newHostToSandboxManager(tokenDir string, logger *log.Logger) *hostToSandboxManager {
	return &hostToSandboxManager{
		tokenDir: tokenDir,
		logger:   logger,
		active:   make(map[string]*hostToSandboxEntry),
	}
}

func (m *hostToSandboxManager) watch() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		m.scan()
	}
}

func (m *hostToSandboxManager) scan() {
	entries, err := os.ReadDir(m.tokenDir)
	if err != nil {
		return
	}

	currentTokens := make(map[string]bool)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, ".") && strings.HasSuffix(name, sandbox.HostToSandboxExt) {
			currentTokens[strings.TrimSuffix(name, sandbox.HostToSandboxExt)] = true
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for token := range currentTokens {
		if _, exists := m.active[token]; !exists {
			if err := m.start(token); err != nil {
				m.logger.Printf("pshield-service: host-to-sandbox start run=%s: %v", sandbox.LogRunID(token), err)
			}
		}
	}

	for token := range m.active {
		if !currentTokens[token] {
			m.stopLocked(token)
		}
	}
}

func (m *hostToSandboxManager) start(token string) error {
	path := filepath.Join(m.tokenDir, token+sandbox.HostToSandboxExt)
	sockPath, ports, err := sandbox.ReadForwardRegistration(path)
	if err != nil {
		return err
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen %s: %w", sockPath, err)
	}

	allowedPorts := make(map[int]bool, len(ports))
	for _, p := range ports {
		allowedPorts[p] = true
	}

	m.logger.Printf("pshield-service: host-to-sandbox listening on %s for ports %v", sockPath, ports)
	go m.acceptLoop(ln, allowedPorts)

	m.active[token] = &hostToSandboxEntry{listener: ln, ports: ports}
	return nil
}

func (m *hostToSandboxManager) acceptLoop(ln net.Listener, allowedPorts map[int]bool) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go m.handleSandboxOutbound(conn, allowedPorts)
	}
}

// handleSandboxOutbound reads the PORT header from the bridge, checks it
// against the allowlist, then dials 127.0.0.1:<port> on the host.
func (m *hostToSandboxManager) handleSandboxOutbound(conn net.Conn, allowedPorts map[int]bool) {
	defer conn.Close()

	port, err := portfwd.ReadPortHeader(conn)
	if err != nil {
		m.logger.Printf("pshield-service: host-to-sandbox header: %v", err)
		return
	}

	if !allowedPorts[port] {
		m.logger.Printf("pshield-service: host-to-sandbox port %d not in allowed list", port)
		return
	}

	host, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		m.logger.Printf("pshield-service: host-to-sandbox dial 127.0.0.1:%d: %v", port, err)
		return
	}
	defer host.Close()

	portfwd.Relay(conn, host)
}

func (m *hostToSandboxManager) stopLocked(token string) {
	entry, ok := m.active[token]
	if !ok {
		return
	}
	entry.listener.Close()
	m.logger.Printf("pshield-service: host-to-sandbox stopped for run=%s", sandbox.LogRunID(token))
	delete(m.active, token)
}

func (m *hostToSandboxManager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for token := range m.active {
		m.stopLocked(token)
	}
}
