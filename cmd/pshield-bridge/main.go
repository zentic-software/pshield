// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// pshield-bridge runs inside a bwrap sandbox.
//
// Launch path: the user invokes the `pshield` binary on the host. `pshield`
// loads the tool's YAML policy, builds the full bwrap argument list (mount
// list, env scrubbing, namespace flags, the unix sockets to bind-mount in
// from the host, etc.), and exec's `bwrap` with `pshield-bridge` as the
// first program inside the new sandbox. `pshield-bridge` then exec/forks
// the actual tool as its own child. This means pshield-bridge runs under
// the same sandbox as the tool — same network namespace (--unshare-net),
// same filesystem view, same env — and is reachable from the tool only via
// 127.0.0.1 inside the sandbox. It cannot see the host network at all; its
// only path off-box is the unix sockets that pshield bind-mounted in.
//
// It has three jobs. In all three the sandboxed tool only ever talks to
// 127.0.0.1 inside the sandbox — it has no idea pshield exists. pshield
// uses pshield-bridge (in-sandbox) plus pshield-service (on host) to make
// 127.0.0.1 do the right thing.
//
// Note: every "unix socket bind-mounted from the host" mentioned below is
// a socket whose directory pshield created on the host and bind-mounted
// into the sandbox before launch. Unix sockets cross the --unshare-net
// netns because they are filesystem objects — that is the only reason
// any of this works under network isolation.
//
// # Job 1: Outbound HTTP(S) proxy
//
// pshield sets HTTP_PROXY=http://127.0.0.1:<port> and HTTPS_PROXY=... in
// the tool's env at launch, plus ALL_PROXY=socks5h://127.0.0.1:<port> (and
// the lowercase spellings of all of them). From the tool's view it is
// talking to a normal local HTTP or SOCKS5 proxy. Both protocols share the
// port: a first byte of 0x05 is a SOCKS5 greeting, anything else HTTP.
// SOCKS5 is CONNECT-only; the bridge turns the target into the same HTTP
// CONNECT request (step 3 onward) and maps the service's status code back
// onto a SOCKS5 reply, so policy and logging are identical.
//
//  1. Tool sends a CONNECT request to 127.0.0.1:<port> on its own loopback.
//  2. pshield-bridge accepts on its in-sandbox TCP listener.
//  3. pshield-bridge injects X-Pshield-Tool and X-Pshield-Token headers
//     identifying the run.
//  4. pshield-bridge dials proxy.sock (unix socket bind-mounted from the
//     host) and forwards the modified request.
//  5. pshield-service accepts on proxy.sock, validates the token, checks
//     the per-tool hostname allowlist, and — on allow — tunnels the
//     connection through the upstream SOCKS5 proxy to the real destination.
//  6. Bytes relay both ways. The tool sees an ordinary HTTPS tunnel.
//
// # Job 2: forward_sandbox_to_host
//
// The sandboxed tool is the listener here — e.g. `npm run dev` is
// listening on 127.0.0.1:<port> inside the sandbox. The goal is to expose
// that listener on the host's own 127.0.0.1 so a host browser can hit the
// dev server. The real listener is locked inside the sandbox, so
// pshield-service stands in as a proxy listener on the host side.
//
//  1. The tool listens on 127.0.0.1:<port> inside the sandbox. pshield
//     does not touch this listener.
//  2. pshield-service listens on the host's own 127.0.0.1:<port> for every
//     registered port (it learns them from the .sandbox_to_host
//     registration file pshield wrote). Nothing else on the host bound the
//     port; pshield-service is a stand-in listener that forwards across
//     the netns boundary.
//  3. pshield-bridge listens on sandbox_to_host.sock (unix socket
//     bind-mounted from the host) inside the sandbox.
//  4. A host client (e.g. a browser) connects to the host's 127.0.0.1:<port>;
//     pshield-service accepts.
//  5. pshield-service dials sandbox_to_host.sock and writes "PORT n".
//  6. pshield-bridge accepts on sandbox_to_host.sock, reads the PORT
//     header, and dials 127.0.0.1:<port> inside the sandbox.
//  7. The tool's listener accepts the dial as a normal localhost client.
//     Bytes relay both ways.
//
// # Job 3: forward_host_to_sandbox
//
// The sandboxed tool is the client here — e.g. `npm test` connects to
// 127.0.0.1:<port> expecting a real service (Postgres, Redis, …). The
// goal is to make the host's existing service reachable inside the
// sandbox at the same 127.0.0.1:<port>.
//
//  1. pshield-bridge listens on TCP 127.0.0.1:<port> inside the sandbox
//     for every registered port.
//  2. pshield-service listens on host_to_sandbox.sock (unix socket
//     bind-mounted from the host) on the host side.
//  3. The tool connects to 127.0.0.1:<port> on its own loopback;
//     pshield-bridge accepts.
//  4. pshield-bridge dials host_to_sandbox.sock and writes "PORT n".
//  5. pshield-service accepts on host_to_sandbox.sock, reads the PORT
//     header, and validates the port against the tool's allowlist
//     (rejects any value not in forward_host_to_sandbox).
//  6. pshield-service dials the real service on the host's 127.0.0.1:<port>.
//  7. Bytes relay both ways. The tool sees the host service as if it were
//     running on its own localhost.
//
// # connect: a stdio relay for ProxyCommand
//
// `pshield-bridge connect HOST PORT` opens a tunnel to HOST:PORT through the
// running bridge (ALL_PROXY, falling back to HTTPS_PROXY) and relays it over
// stdin/stdout, which is what ssh's ProxyCommand (and git's
// GIT_PROXY_COMMAND) expect. It is an ordinary proxy client inside the
// sandbox: the same policy check and log line apply, and it holds no token.
//
// Usage:
//
//	pshield-bridge --socket /run/pshield/proxy.sock \
//	               --port 3128 \
//	               --tool npm \
//	               --token-fd 3 \
//	               -- /usr/bin/npm [args...]
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/bridge"
	"github.com/zentic-software/pshield/internal/portfwd"
	"github.com/zentic-software/pshield/internal/socks5"
	"github.com/zentic-software/pshield/internal/udprelay"
)

// debugEnabled is set from PSHIELD_DEBUG (the same toggle the launcher reads
// on the host; propagated into the sandbox via --setenv by BuildBwrapArgs). It gates
// the per-connection port-forward diagnostics, which are expected failures
// when nothing is listening on the far side and would otherwise spam the
// tool's terminal on every retry.
var debugEnabled bool

// debugLogf logs only when PSHIELD_DEBUG is set. Used for the port-forward
// relay paths where "connection refused" / short reads are normal (the
// forwarded port may legitimately have no listener for a given tool).
func debugLogf(format string, args ...any) {
	if debugEnabled {
		log.Printf(format, args...)
	}
}

// intSliceFlag allows repeated -flag values to accumulate into a slice.
type intSliceFlag []int

func (f *intSliceFlag) String() string { return fmt.Sprintf("%v", *f) }
func (f *intSliceFlag) Set(val string) error {
	n, err := strconv.Atoi(val)
	if err != nil {
		return err
	}
	*f = append(*f, n)
	return nil
}

// readToken reads the run's token from the descriptor pshield passed and
// closes it, so the tool started below does not inherit it. The token never
// travels as an argument: /proc/<pid>/cmdline (this process's, and bwrap's)
// is readable by every process that can see the PID, with no ptrace check.
func readToken(f *os.File) (string, error) {
	if f == nil {
		return "", errors.New("--token-fd: not a descriptor")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", errors.New("read token: empty")
	}
	return token, nil
}

func main() {
	// Multi-call: `pshield-bridge connect HOST PORT` is the ProxyCommand-style
	// relay the content-mount template {{ connect }} expands to.
	if len(os.Args) > 1 && os.Args[1] == "connect" {
		os.Exit(runConnect(os.Args[2:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
	}

	socket := flag.String("socket", "/run/pshield/proxy.sock", "path to pshield-service unix socket")
	port := flag.Int("port", 3128, "TCP port to listen on inside the sandbox for outbound HTTP CONNECT requests")
	tool := flag.String("tool", "", "tool name (passed to pshield-service for policy lookup)")
	tokenFD := flag.Int("token-fd", -1, "inherited descriptor to read the run's token (registered with pshield-service) from")
	udpSocket := flag.String("udp-socket", "", "path to pshield-service's udp.sock inside the sandbox; enables SOCKS5 UDP ASSOCIATE")
	sandboxToHostDir := flag.String("sandbox-to-host-dir", "", "in-sandbox directory holding the unix socket for forward_sandbox_to_host")
	hostToSandboxDir := flag.String("host-to-sandbox-dir", "", "in-sandbox directory holding the unix socket for forward_host_to_sandbox")
	var hostToSandboxPorts intSliceFlag
	flag.Var(&hostToSandboxPorts, "host-to-sandbox-port", "TCP port to listen on inside the sandbox for forward_host_to_sandbox (repeatable)")
	flag.Parse()

	if v := os.Getenv("PSHIELD_DEBUG"); v == "1" || v == "true" {
		debugEnabled = true
	}

	if *tool == "" || *tokenFD < 0 {
		fmt.Fprintln(os.Stderr, "pshield-bridge: --tool and --token-fd are required")
		os.Exit(1)
	}
	token, err := readToken(os.NewFile(uintptr(*tokenFD), "token"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield-bridge: %v\n", err)
		os.Exit(1)
	}

	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "pshield-bridge: no command specified after --")
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatalf("pshield-bridge: listen: %v", err)
	}

	go serveProxy(ln, proxyConfig{socketPath: *socket, udpSocket: *udpSocket, tool: *tool, token: token})

	// forward_sandbox_to_host: pshield-service will dial this unix socket
	// whenever the host receives a connection on 127.0.0.1:<port> for one
	// of the registered ports. Each connection carries a PORT header that
	// tells us which sandbox port to dial. The listener on this socket
	// stays up for the bridge's full lifetime regardless of whether the
	// in-sandbox app on <port> is currently listening — connections that
	// arrive during a gap fast-fail at the inner dial and the client
	// retries.
	if *sandboxToHostDir != "" {
		sockPath := filepath.Join(*sandboxToHostDir, "sandbox_to_host.sock")
		s2hLn, err := net.Listen("unix", sockPath)
		if err != nil {
			log.Fatalf("pshield-bridge: listen sandbox-to-host %q: %v", sockPath, err)
		}
		go serveSandboxToHost(s2hLn)
	}

	// forward_host_to_sandbox: listen on 127.0.0.1:<port> inside the
	// sandbox for each registered port. Whenever the sandboxed tool
	// connects, we dial the host-to-sandbox unix socket and let
	// pshield-service complete the connection to the host's
	// 127.0.0.1:<port>. The listener stays up for the bridge's full
	// lifetime regardless of whether the host-side service on <port> is
	// currently running.
	if *hostToSandboxDir != "" && len(hostToSandboxPorts) > 0 {
		sockPath := filepath.Join(*hostToSandboxDir, "host_to_sandbox.sock")
		for _, p := range hostToSandboxPorts {
			h2sLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				log.Fatalf("pshield-bridge: listen host-to-sandbox port %d: %v", p, err)
			}
			go serveHostToSandbox(h2sLn, sockPath, p)
		}
	}

	// Run the sandboxed tool as a child process so the bridge remains alive
	// to proxy connections for the tool's entire lifetime.
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ() // the profile's environment: bwrap --clearenv dropped the rest

	// Forward signals to the child process.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigs
		if cmd.Process != nil {
			cmd.Process.Signal(sig) //nolint:errcheck
		}
	}()

	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		log.Fatalf("pshield-bridge: exec: %v", err)
	}
}

// proxyConfig is what every outbound handler needs: where pshield-service
// listens and the run's identity, which the bridge attaches to each request.
type proxyConfig struct {
	socketPath string // proxy.sock (TCP: HTTP CONNECT)
	udpSocket  string // udp.sock (SOCKS5 UDP associations); empty disables UDP
	tool       string
	token      string
}

// serveProxy accepts HTTP CONNECT and SOCKS5 requests from sandboxed tools on
// the same port and forwards each one to pshield-service over the proxy unix
// socket.
func serveProxy(ln net.Listener, cfg proxyConfig) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleProxy(conn, cfg)
	}
}

// handleProxy tells the two protocols apart by the first byte: a SOCKS5
// greeting starts with 0x05, an HTTP request with a method name.
func handleProxy(clientConn net.Conn, cfg proxyConfig) {
	defer clientConn.Close()

	br := bufio.NewReader(clientConn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == socks5.Version {
		handleSOCKS(clientConn, br, cfg)
		return
	}
	if !bridge.IsConnect(br) {
		handlePlainHTTP(clientConn, br, cfg)
		return
	}

	raw, err := bridge.ReadConnectRequest(br)
	if err != nil {
		return
	}

	modified, err := bridge.InjectHeaders(raw, cfg.tool, cfg.token)
	if err != nil {
		return
	}

	proxyConn, err := net.Dial("unix", cfg.socketPath)
	if err != nil {
		log.Printf("pshield-bridge: connect to proxy socket %q: %v", cfg.socketPath, err)
		return
	}
	defer proxyConn.Close()

	if _, err := proxyConn.Write(modified); err != nil {
		return
	}

	relay(clientConn, br, proxyConn, proxyConn)
}

// handleSOCKS serves a SOCKS5 client (ALL_PROXY=socks5h://...). The CONNECT
// target is turned into the same HTTP CONNECT request an HTTP client would
// send, so pshield-service applies the identical policy check and log line;
// the service's status code is mapped back onto a SOCKS5 reply. UDP
// ASSOCIATE is handed to handleUDPAssociate.
func handleSOCKS(clientConn net.Conn, br *bufio.Reader, cfg proxyConfig) {
	req, err := socks5.ReadRequest(br, clientConn)
	if err != nil {
		if !errors.Is(err, socks5.ErrHandled) {
			debugLogf("pshield-bridge: socks5: %v", err)
		}
		return
	}
	if req.Cmd == socks5.CmdUDPAssociate {
		handleUDPAssociate(clientConn, br, req, cfg)
		return
	}
	target := req.Target

	modified, err := bridge.InjectHeaders(bridge.ConnectRequest(target, ""), cfg.tool, cfg.token)
	if err != nil {
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}

	proxyConn, err := net.Dial("unix", cfg.socketPath)
	if err != nil {
		log.Printf("pshield-bridge: connect to proxy socket %q: %v", cfg.socketPath, err)
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}
	defer proxyConn.Close()

	if _, err := proxyConn.Write(modified); err != nil {
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}

	pbr := bufio.NewReader(proxyConn)
	status, err := bridge.ReadResponseStatus(pbr)
	if err != nil {
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}
	reply := bridge.SOCKSReply(status)
	if err := socks5.WriteReply(clientConn, reply); err != nil || reply != socks5.ReplySucceeded {
		return
	}

	relay(clientConn, br, proxyConn, pbr)
}

// handleUDPAssociate serves a SOCKS5 UDP association. It opens a UDP relay
// socket on 127.0.0.1 inside the sandbox, opens one udp.sock connection to
// pshield-service for the association, and shuttles datagrams between them
// verbatim: the service parses, policy-checks, and sends each one, and only
// delivers replies from addresses the association has sent to. Local
// datagrams are accepted only from the client (bridge.UDPClient). The
// association ends with the client's TCP control connection, or when the
// service closes it (idle timeout).
func handleUDPAssociate(clientConn net.Conn, br *bufio.Reader, req socks5.Request, cfg proxyConfig) {
	if cfg.udpSocket == "" {
		socks5.WriteReply(clientConn, socks5.ReplyCommandNotSupported) //nolint:errcheck
		return
	}
	relayConn, err := net.Dial("unixpacket", cfg.udpSocket)
	if err != nil {
		log.Printf("pshield-bridge: connect to UDP relay socket %q: %v", cfg.udpSocket, err)
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}
	defer relayConn.Close()

	buf := make([]byte, udprelay.MaxMessage)
	relayConn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	if _, err := relayConn.Write(udprelay.Hello(cfg.tool, cfg.token)); err != nil {
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}
	n, err := relayConn.Read(buf)
	if err != nil || string(buf[:n]) != udprelay.OK {
		reply := socks5.ReplyGeneralFailure
		if err == nil {
			reply = socks5.ReplyNotAllowed
			debugLogf("pshield-bridge: UDP association refused: %s", buf[:n])
		}
		socks5.WriteReply(clientConn, reply) //nolint:errcheck
		return
	}
	relayConn.SetDeadline(time.Time{}) //nolint:errcheck

	controlIP := net.IPv4(127, 0, 0, 1)
	if tcp, ok := clientConn.RemoteAddr().(*net.TCPAddr); ok {
		controlIP = tcp.IP
	}
	declaredPort := 0
	if _, p, err := net.SplitHostPort(req.Target); err == nil {
		declaredPort, _ = strconv.Atoi(p)
	}
	client := bridge.NewUDPClient(controlIP, declaredPort)

	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: controlIP})
	if err != nil {
		socks5.WriteReply(clientConn, socks5.ReplyGeneralFailure) //nolint:errcheck
		return
	}
	defer local.Close()
	bound := local.LocalAddr().(*net.UDPAddr)
	if err := socks5.WriteReplyAddr(clientConn, socks5.Addr{Host: bound.IP.String(), Port: bound.Port}); err != nil {
		return
	}

	// client → service
	go func() {
		sendFailed := false
		b := make([]byte, udprelay.MaxMessage)
		for {
			n, from, err := local.ReadFromUDP(b)
			if err != nil {
				return
			}
			// Drop strangers and fragments (FRAG != 0) here; everything
			// else is checked by the service.
			if !client.Accept(from) || n < 3 || b[2] != 0 {
				continue
			}
			if _, err := relayConn.Write(b[:n]); err != nil {
				// Only a closed relay ends the association; a datagram the
				// relay refuses is dropped, like any lost datagram.
				if errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
					return
				}
				if !sendFailed {
					sendFailed = true
					debugLogf("pshield-bridge: UDP datagram to the relay dropped (%d bytes): %v", n, err)
				}
			}
		}
	}()
	// service → client; a closed relay (idle timeout) ends the association.
	go func() {
		replyFailed := false
		b := make([]byte, udprelay.MaxMessage)
		for {
			n, err := relayConn.Read(b)
			if err != nil {
				clientConn.Close()
				return
			}
			if to := client.Addr(); to != nil {
				if _, err := local.WriteToUDP(b[:n], to); err != nil && !replyFailed {
					replyFailed = true
					debugLogf("pshield-bridge: UDP reply to the client dropped (%d bytes): %v", n, err)
				}
			}
		}
	}()

	// The association lives as long as the TCP control connection.
	io.Copy(io.Discard, br) //nolint:errcheck
}

// handlePlainHTTP serves a plain-HTTP proxy request ("GET http://host/path",
// what clients send for http:// URLs through HTTP_PROXY). The bridge opens an
// ordinary CONNECT to host:port (port 80 by default), so pshield-service
// applies the same tcp policy check and log line as for HTTPS, and writes
// the request through the tunnel in origin form with Connection: close. The
// service therefore never parses HTTP, and the bridge's token headers go on
// the CONNECT only, never to the origin.
func handlePlainHTTP(clientConn net.Conn, br *bufio.Reader, cfg proxyConfig) {
	req, err := http.ReadRequest(br)
	if err != nil {
		clientConn.Write(bridge.HTTPError(http.StatusBadRequest, "malformed request")) //nolint:errcheck
		return
	}
	target, hint, err := bridge.PrepareOriginRequest(req)
	if err != nil {
		clientConn.Write(bridge.HTTPError(http.StatusBadRequest, err.Error())) //nolint:errcheck
		return
	}

	modified, err := bridge.InjectHeaders(bridge.ConnectRequest(target, hint), cfg.tool, cfg.token)
	if err != nil {
		clientConn.Write(bridge.HTTPError(http.StatusInternalServerError, "internal error")) //nolint:errcheck
		return
	}
	proxyConn, err := net.Dial("unix", cfg.socketPath)
	if err != nil {
		log.Printf("pshield-bridge: connect to proxy socket %q: %v", cfg.socketPath, err)
		clientConn.Write(bridge.HTTPError(http.StatusBadGateway, "pshield-service unreachable")) //nolint:errcheck
		return
	}
	defer proxyConn.Close()
	if _, err := proxyConn.Write(modified); err != nil {
		return
	}

	pbr := bufio.NewReader(proxyConn)
	status, err := bridge.ReadResponseStatus(pbr)
	if err != nil {
		clientConn.Write(bridge.HTTPError(http.StatusBadGateway, "no response from pshield-service")) //nolint:errcheck
		return
	}
	if status != http.StatusOK {
		msg := "connection to " + target + " failed"
		if status == http.StatusForbidden {
			msg = "connection to " + target + " blocked by policy"
		}
		clientConn.Write(bridge.HTTPError(status, msg)) //nolint:errcheck
		return
	}

	if err := req.Write(proxyConn); err != nil {
		return
	}
	relay(clientConn, br, proxyConn, pbr)
}

// relay copies bytes both ways. Each side is read through its reader (which
// may hold bytes already buffered while parsing the handshake) and written
// through its connection. When the client finishes sending, its EOF is passed
// on as a half-close and the reply is still relayed; when the far side
// finishes, the relay ends and the caller's deferred Close calls tear down
// both connections.
func relay(clientConn net.Conn, clientR io.Reader, proxyConn net.Conn, proxyR io.Reader) {
	go func() {
		io.Copy(proxyConn, clientR) //nolint:errcheck
		if cw, ok := proxyConn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite() //nolint:errcheck
		}
	}()
	io.Copy(clientConn, proxyR) //nolint:errcheck
}

// serveSandboxToHost accepts connections that pshield-service forwards from
// the host's 127.0.0.1:<port> into our in-sandbox unix socket. Each
// connection carries a PORT header naming the sandbox-side port to dial.
func serveSandboxToHost(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleSandboxToHost(conn)
	}
}

// handleSandboxToHost reads the PORT header, dials the sandboxed app on
// 127.0.0.1:<port> inside the sandbox, and relays bytes bidirectionally.
func handleSandboxToHost(conn net.Conn) {
	defer conn.Close()

	port, err := portfwd.ReadPortHeader(conn)
	if err != nil {
		debugLogf("pshield-bridge: sandbox-to-host header: %v", err)
		return
	}

	local, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		// Expected when no tool is listening on <port> inside the sandbox
		// (e.g. this run is `claude`, not the dev server the workspace
		// declared forward_sandbox_to_host for). Debug-only to avoid spam.
		debugLogf("pshield-bridge: sandbox-to-host dial 127.0.0.1:%d: %v", port, err)
		return
	}
	defer local.Close()

	portfwd.Relay(conn, local)
}

// serveHostToSandbox accepts connections from the sandboxed tool on the
// in-sandbox 127.0.0.1:<port> we listen on for forward_host_to_sandbox and
// relays each one to the host via the host-to-sandbox unix socket.
func serveHostToSandbox(ln net.Listener, sockPath string, port int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleHostToSandbox(conn, sockPath, port)
	}
}

// handleHostToSandbox dials the host-to-sandbox unix socket, sends the
// PORT header so pshield-service knows which host port to dial, and relays
// bytes bidirectionally.
func handleHostToSandbox(conn net.Conn, sockPath string, port int) {
	defer conn.Close()

	ux, err := net.Dial("unix", sockPath)
	if err != nil {
		log.Printf("pshield-bridge: host-to-sandbox dial %s: %v", sockPath, err)
		return
	}
	defer ux.Close()

	if err := portfwd.WritePortHeader(ux, port); err != nil {
		log.Printf("pshield-bridge: host-to-sandbox write header: %v", err)
		return
	}

	portfwd.Relay(conn, ux)
}
