// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Command probe is the integration-test driver that runs inside a pshield
// sandbox. It exposes a small set of subcommands so the same binary can
// exercise every sandbox boundary the integration suite needs to verify:
//
//	probe net        — outbound HTTP CONNECT allow/deny assertions
//	probe raw        — one CONNECT with chosen headers, via $HTTP_PROXY or a socket
//	probe socks      — outbound SOCKS5 CONNECT allow/deny assertions via $ALL_PROXY
//	probe udp        — SOCKS5 UDP ASSOCIATE allow/deny assertions via $ALL_PROXY
//	probe http       — plain-HTTP GET through $HTTP_PROXY, asserting the status
//	probe contains   — assert a file's content contains a string
//	probe bulk       — large echo transfer through one tunnel (http or socks)
//	probe parallel   — many concurrent echo transfers
//	probe http-echo  — large chunked plain-HTTP POST echoed back
//	probe udp-burst  — sustained UDP through one SOCKS5 association
//	probe direct     — a connection bypassing the proxy must fail at once
//	probe tls        — real TLS handshake through a tunnel (SNI, ALPN, cert)
//	probe fs         — read/write/stat/umount/rename/remove/chmod/mount/connect attempts
//	probe env        — environment-variable presence/value assertions
//	probe ns         — print /proc/self/ns/<name> inode for namespace compares
//	probe listen     — TCP listen, accept once, echo a fixed banner
//	probe dial       — TCP dial and print response
//	probe args       — print os.Args[1:] verbatim (forced-args verification)
//	probe argv0      — print os.Args[0], which must exist, and /proc/self/exe
//	probe getpwuid   — resolve the current uid via NSS (getpwuid path)
//
// Probe always exits 0 on full success, 1 on the first failed assertion or
// I/O error. Stdout carries OK lines so tests can grep them; stderr carries
// failures.
//
// The binary deliberately has no third-party dependencies: it must build
// against the same Go toolchain as pshield itself and run inside a minimal
// sandbox (only PATH and the binaries listed in filesystem.ro).
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/socks5"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: probe <subcommand> [args...]")
	}
	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "net":
		runNet(args)
	case "raw":
		runRaw(args)
	case "socks":
		runSOCKS(args)
	case "udp":
		runUDP(args)
	case "http":
		runHTTP(args)
	case "contains":
		runContains(args)
	case "bulk":
		runBulk(args)
	case "parallel":
		runParallel(args)
	case "http-echo":
		runHTTPEcho(args)
	case "udp-burst":
		runUDPBurst(args)
	case "direct":
		runDirect(args)
	case "tls":
		runTLS(args)
	case "fs":
		runFS(args)
	case "env":
		runEnv(args)
	case "ns":
		runNS(args)
	case "listen":
		runListen(args)
	case "dial":
		runDial(args)
	case "args":
		runArgs(args)
	case "argv0":
		runArgv0()
	case "getpwuid":
		runGetpwuid(args)
	case "linger":
		runLinger(args)
	case "exec":
		runExec(args)
	default:
		fail("probe: unknown subcommand %q", sub)
	}
}

// runExec replaces the probe with args[0] (an absolute path) and its
// arguments, inside the sandbox.
func runExec(args []string) {
	if len(args) == 0 {
		fail("usage: probe exec PATH [ARG...]")
	}
	if err := syscall.Exec(args[0], args, os.Environ()); err != nil {
		fail("exec %s: %v", args[0], err)
	}
}

// ── net ──────────────────────────────────────────────────────────────────────

// runNet replays the original probe behaviour: each arg is allow=host:port or
// deny=host:port; we send a bare HTTP CONNECT through $HTTP_PROXY and assert
// the response.
func runNet(args []string) {
	if len(args) == 0 {
		fail("probe net: need at least one allow=h:p or deny=h:p")
	}
	httpProxy := os.Getenv("HTTP_PROXY")
	if httpProxy == "" {
		fail("probe net: HTTP_PROXY not set")
	}
	u, err := url.Parse(httpProxy)
	if err != nil {
		fail("probe net: parse HTTP_PROXY %q: %v", httpProxy, err)
	}
	proxyAddr := u.Host

	failed := false
	for _, arg := range args {
		directive, target, ok := strings.Cut(arg, "=")
		if !ok || (directive != "allow" && directive != "deny") {
			fail("probe net: bad arg %q (want allow=h:p or deny=h:p)", arg)
		}
		status := connectVia(proxyAddr, target)
		got200 := strings.Contains(status, "200")
		wantAllow := directive == "allow"
		if wantAllow == got200 {
			fmt.Printf("probe net: OK   %s=%s status=%q\n", directive, target, status)
			continue
		}
		fmt.Fprintf(os.Stderr, "probe net: FAIL %s=%s status=%q\n", directive, target, status)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}

// runLinger stands in for a tool that cleans up over the network when
// interrupted: it prints "LINGER ready", waits for SIGINT or SIGTERM (later
// ones are ignored), waits delay ms more (default 500: by then a terminal
// Ctrl-C has killed the outer bwrap), CONNECTs to h:p through $HTTP_PROXY,
// prints "LINGER status=<line>", and exits 0.
func runLinger(args []string) {
	if len(args) < 1 || len(args) > 2 {
		fail("probe linger: usage: probe linger <host:port> [delay-ms]")
	}
	delay := 500 * time.Millisecond
	if len(args) == 2 {
		ms, err := strconv.Atoi(args[1])
		if err != nil {
			fail("probe linger: delay %q: %v", args[1], err)
		}
		delay = time.Duration(ms) * time.Millisecond
	}
	u, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || u.Host == "" {
		fail("probe linger: HTTP_PROXY not set")
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	fmt.Println("LINGER ready")
	<-sigs
	time.Sleep(delay)
	fmt.Printf("LINGER status=%q\n", connectVia(u.Host, args[0]))
	os.Exit(0)
}

// runRaw sends one CONNECT for h:p carrying the given extra header lines,
// either to $HTTP_PROXY (via "proxy") or straight to a unix socket path, and
// asserts the response status code. It is how a tool would try to speak for
// the bridge.
//
//	probe raw proxy|<socket> <host:port> <want-status> ["Name: value" ...]
func runRaw(args []string) {
	if len(args) < 3 {
		fail(`probe raw: usage: probe raw proxy|<socket> <host:port> <want-status> ["Name: value" ...]`)
	}
	via, target, want := args[0], args[1], args[2]
	var conn net.Conn
	var err error
	if via == "proxy" {
		u, perr := url.Parse(os.Getenv("HTTP_PROXY"))
		if perr != nil || u.Host == "" {
			fail("probe raw: HTTP_PROXY not set")
		}
		conn, err = net.DialTimeout("tcp", u.Host, 5*time.Second)
	} else {
		conn, err = net.DialTimeout("unix", via, 5*time.Second)
	}
	if err != nil {
		fail("probe raw: dial %s: %v", via, err)
	}
	defer conn.Close()
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	for _, h := range args[3:] {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		fail("probe raw: write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		fail("probe raw: read status: %v", err)
	}
	status = strings.TrimRight(status, "\r\n")
	if f := strings.Fields(status); len(f) < 2 || f[1] != want {
		fail("probe raw: %s via %s: want %s, got %q", target, via, want, status)
	}
	fmt.Printf("probe raw: OK   %s via %s status=%q\n", target, via, status)
}

func connectVia(proxyAddr, target string) string {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fmt.Sprintf("error:dial:%v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	sc := bufio.NewScanner(conn)
	if sc.Scan() {
		return sc.Text()
	}
	return "error:no-response"
}

// runSOCKS is runNet over SOCKS5: each arg is allow=host:port or
// deny=host:port, sent as a SOCKS5 CONNECT (domain-name address, i.e.
// socks5h) to the proxy named by $ALL_PROXY. allow expects success; deny
// expects reply 0x02 ("not allowed by ruleset") specifically, so a deny
// cannot pass on some unrelated failure.
func runSOCKS(args []string) {
	if len(args) == 0 {
		fail("probe socks: need at least one allow=h:p or deny=h:p")
	}
	allProxy := os.Getenv("ALL_PROXY")
	u, err := url.Parse(allProxy)
	if err != nil || u.Scheme != "socks5h" {
		fail("probe socks: ALL_PROXY = %q, want socks5h://host:port", allProxy)
	}

	failed := false
	for _, arg := range args {
		directive, target, ok := strings.Cut(arg, "=")
		if !ok || (directive != "allow" && directive != "deny") {
			fail("probe socks: bad arg %q (want allow=h:p or deny=h:p)", arg)
		}
		conn, err := socks5.Dial(u.Host, target)
		if conn != nil {
			conn.Close()
		}
		var pass bool
		if directive == "allow" {
			pass = err == nil
		} else {
			pass = err != nil && strings.Contains(err.Error(), "reply code 0x2")
		}
		if pass {
			fmt.Printf("probe socks: OK   %s=%s err=%v\n", directive, target, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "probe socks: FAIL %s=%s err=%v\n", directive, target, err)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}

// runUDP is runSOCKS for UDP: one SOCKS5 UDP association through $ALL_PROXY,
// then for each allow=host:port / deny=host:port a datagram to that target.
// allow expects the payload echoed back (the test runs a UDP echo server);
// deny expects no reply within a second.
func runUDP(args []string) {
	if len(args) == 0 {
		fail("probe udp: need at least one allow=h:p or deny=h:p")
	}
	u, err := url.Parse(os.Getenv("ALL_PROXY"))
	if err != nil || u.Scheme != "socks5h" {
		fail("probe udp: ALL_PROXY = %q, want socks5h://host:port", os.Getenv("ALL_PROXY"))
	}
	ctrl, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		fail("probe udp: dial %s: %v", u.Host, err)
	}
	defer ctrl.Close()
	ctrl.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	// Greeting (no auth), then UDP ASSOCIATE with an unknown source (0.0.0.0:0).
	ctrl.Write([]byte{0x05, 0x01, 0x00})                         //nolint:errcheck
	io.ReadFull(ctrl, make([]byte, 2))                           //nolint:errcheck
	ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
	reply := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, reply); err != nil || reply[1] != 0x00 || reply[3] != 0x01 {
		fail("probe udp: UDP ASSOCIATE failed: reply %x, %v", reply, err)
	}
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(reply[8])<<8 | int(reply[9])}

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fail("probe udp: listen: %v", err)
	}
	defer pc.Close()

	failed := false
	for i, arg := range args {
		directive, target, ok := strings.Cut(arg, "=")
		if !ok || (directive != "allow" && directive != "deny") {
			fail("probe udp: bad arg %q (want allow=h:p or deny=h:p)", arg)
		}
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			fail("probe udp: bad target %q", target)
		}
		port, _ := strconv.Atoi(portStr)
		dst := socks5.Addr{Host: host, Port: port, Domain: net.ParseIP(host) == nil}
		payload := fmt.Sprintf("probe-udp-%d", i)
		pc.WriteToUDP(socks5.AppendUDPDatagram(nil, dst, []byte(payload)), relay) //nolint:errcheck

		wait := 5 * time.Second
		if directive == "deny" {
			wait = time.Second
		}
		pc.SetReadDeadline(time.Now().Add(wait)) //nolint:errcheck
		b := make([]byte, 65535)
		got := ""
		if n, _, err := pc.ReadFromUDP(b); err == nil {
			if _, p, err := socks5.ParseUDPDatagram(b[:n]); err == nil {
				got = string(p)
			}
		}
		if (directive == "allow") == (got == payload) {
			fmt.Printf("probe udp: OK   %s=%s reply=%q\n", directive, target, got)
			continue
		}
		fmt.Fprintf(os.Stderr, "probe udp: FAIL %s=%s reply=%q\n", directive, target, got)
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}

// runHTTP sends `GET <url>` through $HTTP_PROXY (the absolute-form request
// proxy clients use for http:// URLs) and asserts the status code; the body
// is printed for the test to inspect.
//
//	probe http <url> <want-status>
func runHTTP(args []string) {
	if len(args) != 2 {
		fail("probe http: usage: probe http <url> <want-status>")
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment},
	}
	resp, err := client.Get(args[0])
	if err != nil {
		fail("probe http: GET %s: %v", args[0], err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fmt.Printf("probe http: status=%d body=%q\n", resp.StatusCode, body)
	if strconv.Itoa(resp.StatusCode) != args[1] {
		fail("probe http: status %d, want %s", resp.StatusCode, args[1])
	}
}

// runContains asserts that the file at path contains substr.
//
//	probe contains <path> <substr>
func runContains(args []string) {
	if len(args) != 2 {
		fail("probe contains: usage: probe contains <path> <substr>")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fail("probe contains: %v", err)
	}
	if !strings.Contains(string(data), args[1]) {
		fail("probe contains: %s = %q, missing %q", args[0], data, args[1])
	}
	fmt.Printf("probe contains: OK   %s\n", args[0])
}

// ── fs ───────────────────────────────────────────────────────────────────────

// runFS executes a single filesystem operation and prints the outcome.
//
//	probe fs read <path>          — open RDONLY, print first 64 bytes or err
//	probe fs write <path>         — open RDWR|CREATE, write "ok", err on failure
//	probe fs stat <path>          — stat, print exists/missing
//	probe fs umount <path>        — umount2(MNT_DETACH), print errno
//
// Exit code is 0 only when the operation matches the expected verb in the
// fourth arg ("ok" or "fail"). This makes assertions explicit at the call
// site so a passing op cannot be mistaken for a failing one.
//
// Several <op> <path> <ok|fail> triples may follow one another; each is
// checked in order and the first failure exits 1.
func runFS(args []string) {
	if len(args) < 3 || len(args)%3 != 0 {
		fail("probe fs: usage: probe fs <read|write|stat|umount|rename|remove|chmod|mount|connect> <path> <ok|fail> [...]")
	}
	for i := 0; i < len(args); i += 3 {
		runFSOne(args[i], args[i+1], args[i+2])
	}
}

func runFSOne(op, path, want string) {
	if want != "ok" && want != "fail" {
		fail("probe fs: third arg must be ok or fail (got %q)", want)
	}

	var opErr error
	var detail string
	switch op {
	case "read":
		f, err := os.Open(path)
		if err != nil {
			opErr = err
			break
		}
		buf := make([]byte, 64)
		n, _ := f.Read(buf)
		f.Close()
		detail = fmt.Sprintf("read %d bytes", n)
	case "write":
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			opErr = err
			break
		}
		_, opErr = f.Write([]byte("ok"))
		f.Close()
	case "stat":
		_, opErr = os.Stat(path)
		if opErr == nil {
			detail = "exists"
		}
	case "umount":
		// MNT_DETACH would still succeed on a regular dir; use 0 to force
		// EINVAL/EPERM on bind-mounted points. MNT_LOCKED on bwrap mounts
		// blocks unmount even for the namespace owner.
		opErr = syscall.Unmount(path, 0)
	case "rename":
		// Moving a directory aside is how a tool would swap out a tree that
		// holds a ro mount: the mount moves with it. Fails with EBUSY on a
		// mount point.
		opErr = os.Rename(path, path+".moved")
	case "remove":
		opErr = os.Remove(path)
	case "chmod":
		// Mode 0 on a socket shared by every run would cut them all off.
		opErr = os.Chmod(path, 0)
	case "mount":
		// Bind the path onto itself: needs CAP_SYS_ADMIN, which bwrap drops.
		opErr = syscall.Mount(path, path, "", syscall.MS_BIND, "")
	case "connect":
		// A unix socket: proxy.sock is a stream socket, udp.sock seqpacket.
		var c net.Conn
		c, opErr = net.Dial("unix", path)
		if errors.Is(opErr, syscall.EPROTOTYPE) {
			c, opErr = net.Dial("unixpacket", path)
		}
		if c != nil {
			c.Close()
		}
	default:
		fail("probe fs: unknown op %q", op)
	}

	gotOK := opErr == nil
	wantOK := want == "ok"
	if gotOK == wantOK {
		fmt.Printf("probe fs: OK   %s %s want=%s err=%v %s\n", op, path, want, opErr, detail)
		return
	}
	fmt.Fprintf(os.Stderr, "probe fs: FAIL %s %s want=%s err=%v %s\n", op, path, want, opErr, detail)
	os.Exit(1)
}

// ── env ──────────────────────────────────────────────────────────────────────

// runEnv asserts on environment variables.
//
//	probe env present <NAME>           — must be set (any value)
//	probe env absent  <NAME>           — must be unset
//	probe env equals  <NAME> <VALUE>   — must equal VALUE exactly
func runEnv(args []string) {
	if len(args) < 2 {
		fail("probe env: usage: probe env <present|absent|equals> NAME [VALUE]")
	}
	op, name := args[0], args[1]
	val, present := os.LookupEnv(name)
	switch op {
	case "present":
		if !present {
			fail("probe env: %s expected present, got unset", name)
		}
		fmt.Printf("probe env: OK   %s present (value=%q)\n", name, val)
	case "absent":
		if present {
			fail("probe env: %s expected absent, got %q", name, val)
		}
		fmt.Printf("probe env: OK   %s absent\n", name)
	case "equals":
		if len(args) < 3 {
			fail("probe env equals: missing VALUE")
		}
		want := args[2]
		if !present {
			fail("probe env: %s expected %q, got unset", name, want)
		}
		if val != want {
			fail("probe env: %s expected %q, got %q", name, want, val)
		}
		fmt.Printf("probe env: OK   %s == %q\n", name, want)
	default:
		fail("probe env: unknown op %q", op)
	}
}

// ── ns ───────────────────────────────────────────────────────────────────────

// runNS reads /proc/self/ns/<name> and prints its inode. Tests compare the
// inode against the host's namespace to verify (un)sharing.
func runNS(args []string) {
	if len(args) != 1 {
		fail("probe ns: usage: probe ns <net|pid|ipc|uts|mnt|user>")
	}
	target := filepath.Join("/proc/self/ns", args[0])
	link, err := os.Readlink(target)
	if err != nil {
		fail("probe ns: readlink %s: %v", target, err)
	}
	// Format is "net:[4026531840]" — emit on stdout for the test to parse.
	fmt.Printf("probe ns: %s %s\n", args[0], link)
}

// ── listen ───────────────────────────────────────────────────────────────────

// runListen binds 127.0.0.1:<port>, prints "listening" once the socket is
// open, then accepts every incoming connection writing "PROBE-OK\n" to each.
// It runs until the deadline elapses, so port-forwarding tests can retry the
// host-side dial freely while pshield-service catches up to the registration.
//
//	probe listen <port> <timeoutMs>
func runListen(args []string) {
	if len(args) < 2 {
		fail("probe listen: usage: probe listen <port> <timeoutMs>")
	}
	port, err := strconv.Atoi(args[0])
	if err != nil {
		fail("probe listen: bad port %q: %v", args[0], err)
	}
	timeoutMs, err := strconv.Atoi(args[1])
	if err != nil {
		fail("probe listen: bad timeout %q: %v", args[1], err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		fail("probe listen: %v", err)
	}
	defer ln.Close()
	fmt.Printf("probe listen: listening on 127.0.0.1:%d\n", port)

	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if l, ok := ln.(*net.TCPListener); ok {
			l.SetDeadline(deadline) //nolint:errcheck
		}
		c, err := ln.Accept()
		if err != nil {
			break // deadline or shutdown
		}
		c.Write([]byte("PROBE-OK\n")) //nolint:errcheck
		c.Close()
	}
	fmt.Println("probe listen: deadline reached")
}

// ── dial ─────────────────────────────────────────────────────────────────────

// runDial connects to host:port, reads up to 64 bytes, and prints the result.
// On the want=ok path the probe retries for up to 5 seconds — pshield-service
// polls registrations every 500 ms, so tools that dial early can race the
// host-side socket creation. Retrying makes the test deterministic without
// inserting host-side sleeps.
//
//	probe dial <host:port> <ok|fail>
func runDial(args []string) {
	if len(args) < 2 {
		fail("probe dial: usage: probe dial <host:port> <ok|fail>")
	}
	target, want := args[0], args[1]
	if want != "ok" && want != "fail" {
		fail("probe dial: expectation must be ok or fail (got %q)", want)
	}

	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	var conn net.Conn
	for {
		c, err := net.DialTimeout("tcp", target, 500*time.Millisecond)
		if err == nil {
			c.SetReadDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck
			buf := make([]byte, 64)
			n, _ := io.ReadFull(c, buf[:8])
			if n > 0 {
				if want == "fail" {
					c.Close()
					fail("probe dial: %s want=fail but dial succeeded (read %d: %q)", target, n, buf[:n])
				}
				fmt.Printf("probe dial: OK   %s want=ok read=%q\n", target, buf[:n])
				c.Close()
				return
			}
			c.Close()
			lastErr = fmt.Errorf("read returned 0 bytes")
		} else {
			lastErr = err
		}
		if want != "ok" {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
		_ = conn
	}
	if want == "fail" {
		fmt.Printf("probe dial: OK   %s want=fail err=%v\n", target, lastErr)
		return
	}
	fail("probe dial: %s want=ok last err=%v", target, lastErr)
}

// ── args ─────────────────────────────────────────────────────────────────────

// runArgs prints every argument on its own line so tests can verify
// forced_append injection.
func runArgs(args []string) {
	for _, a := range args {
		fmt.Println(a)
	}
}

// runArgv0 prints the name the probe was run by and the file that runs. The
// name must be a path that exists, as it does when a shell runs a tool.
//
//	probe argv0      — print "ARGV0 <os.Args[0]>" and "EXE <file>"
func runArgv0() {
	if _, err := os.Stat(os.Args[0]); err != nil {
		fail("argv0: %v", err)
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		fail("argv0: %v", err)
	}
	fmt.Printf("ARGV0 %s\nEXE %s\n", os.Args[0], exe)
}

// runGetpwuid resolves the current uid through the NSS/passwd path — the same
// lookup ssh-keygen/git/gpg perform via getpwuid(3). It fails the way those
// tools do when /etc/passwd lacks an entry for the sandbox uid.
//
//	probe getpwuid    — look up os.Getuid(); print "USER <name> uid=<n>" or fail
func runGetpwuid(_ []string) {
	uid := os.Getuid()
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		fail("probe getpwuid: no user for uid %d: %v", uid, err)
	}
	fmt.Printf("probe getpwuid: OK   USER %s uid=%d home=%s\n", u.Username, uid, u.HomeDir)
}

// ── helpers ──────────────────────────────────────────────────────────────────

func fail(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
