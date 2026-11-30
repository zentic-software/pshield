// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package proxy implements the pshield filtering proxy handler.
package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/sandbox"
)

// Dialer is a function that connects to targetAddr through an upstream proxy
// (socks5.Dial or httpproxy.Dial).
// Injected to allow testing without a real proxy.
type Dialer func(proxyAddr, targetAddr string) (net.Conn, error)

// Handler processes incoming CONNECT requests from pshield-bridge.
type Handler struct {
	ConfigDir string
	ShareDir  string // fallback policy dir (e.g. /usr/share/pshield); empty disables fallback
	TokenDir  string
	// UpstreamProxy is the address (host:port) of the upstream proxy that Dial
	// tunnels through. When empty, no upstream proxy is configured and every
	// allowed target is dialled directly.
	UpstreamProxy string
	// NoProxy is a comma-separated list of hosts/CIDRs that bypass the upstream
	// proxy and are dialled directly. Loaded from config.yaml no_proxy. It has
	// no effect when UpstreamProxy is empty (everything is already direct).
	NoProxy string
	Logger  *log.Logger
	// Dial tunnels to a target through UpstreamProxy. Defaults to socks5.Dial;
	// pshield-service swaps in httpproxy.Dial for an HTTP upstream. Unused when
	// UpstreamProxy is empty.
	Dial       Dialer
	DirectDial func(addr string) (net.Conn, error) // defaults to GuardedDial; used for NoProxy and direct-mode hosts
	// RequestTimeout bounds how long Handle waits for the CONNECT request
	// header. Defaults to DefaultRequestTimeout; tests shorten it.
	RequestTimeout time.Duration

	// UDP relay (HandleUDP). All optional; tests inject them.
	Resolve        func(host string) ([]net.IP, error) // defaults to the system resolver
	IsForbidden    func(net.IP) bool                   // defaults to ForbiddenIP
	ListenUDP      func() (net.PacketConn, error)      // defaults to an ephemeral host UDP socket
	UDPIdleTimeout time.Duration                       // defaults to DefaultUDPIdleTimeout

	udpMu    sync.Mutex
	udpCount map[string]int // open associations per token

	runsMu sync.Mutex
	runs   map[string]map[io.Closer]struct{} // open tunnels and UDP associations per token (track)
}

// New returns a Handler with production defaults. dial is the upstream
// tunnelling function paired with upstreamProxy (e.g. socks5.Dial or
// httpproxy.Dial); pass an empty upstreamProxy for direct (no upstream proxy)
// networking.
func New(configDir, shareDir, tokenDir, upstreamProxy, noProxy string, dial Dialer, logger *log.Logger) *Handler {
	return &Handler{
		ConfigDir:     configDir,
		ShareDir:      shareDir,
		TokenDir:      tokenDir,
		UpstreamProxy: upstreamProxy,
		NoProxy:       noProxy,
		Logger:        logger,
		Dial:          dial,
		DirectDial:    GuardedDial,
	}
}

// DefaultRequestTimeout bounds how long Handle waits for a whole CONNECT
// request header. Anything inside a sandbox can dial proxy.sock, and without
// a deadline it could hold idle connections until the shared service ran out
// of file descriptors. The bridge sends its request at once.
const DefaultRequestTimeout = 10 * time.Second

// Handle processes one connection from pshield-bridge. Every outbound TCP
// path ends here as an HTTP CONNECT: the bridge turns SOCKS5 CONNECTs and
// plain-HTTP proxy requests into one, so this is the single TCP policy check.
func (h *Handler) Handle(conn net.Conn) {
	defer conn.Close()

	timeout := h.RequestTimeout
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	conn.SetReadDeadline(time.Now().Add(timeout)) //nolint:errcheck
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{}) //nolint:errcheck // a tunnel may idle

	if req.Method != "CONNECT" {
		writeHTTPError(conn, http.StatusMethodNotAllowed, "Method Not Allowed")
		return
	}

	// The bridge sends each exactly once. A second value can only come from
	// the tool, so it fails validation rather than racing the bridge's.
	tool := soleHeader(req.Header, "X-Pshield-Tool")
	token := soleHeader(req.Header, "X-Pshield-Token")
	target := req.Host // "hostname:port"
	var extra []string
	if r := req.Header.Get(RequestHintHeader); r != "" {
		extra = append(extra, "request="+quoteField(r, 200))
	}

	hostname, port, splitErr := splitTarget(target)
	if splitErr != nil {
		writeHTTPError(conn, http.StatusBadRequest, "Bad Request")
		return
	}

	// Log decisions BEFORE the HTTP response in every branch. The proxy is the
	// audit boundary; a client (or an integration test) must never observe a
	// response before the corresponding log entry is durable.
	if !h.validateToken(token, tool) {
		h.logDecision("BLOCKED", untrustedTool(tool), token, target, "invalid_token", "", fieldProto(policy.ProtoTCP))
		writeHTTPError(conn, http.StatusForbidden, "Forbidden")
		return
	}

	rules, profilePath, err := h.loadRules(tool, token)
	if err != nil {
		h.logDecision("ERROR", tool, token, target, err.Error(), profilePath, fieldProto(policy.ProtoTCP))
		writeHTTPError(conn, http.StatusInternalServerError, "Internal Server Error")
		return
	}

	verdict := policy.CheckNet(rules, policy.ProtoTCP, hostname, port)
	if !verdict.Allowed {
		h.logDecision("BLOCKED", tool, token, target, verdict.Detail, profilePath, append(extra, fieldProto(policy.ProtoTCP))...)
		writeHTTPError(conn, http.StatusForbidden, "Forbidden")
		return
	}
	extra = append(extra, fieldProto(policy.ProtoTCP), "rule="+quoteField(verdict.Rule, 0))
	if ip := net.ParseIP(hostname); ip != nil && h.forbidden(ip) {
		h.logDecision("BLOCKED", tool, token, target, DetailForbiddenAddress, profilePath, extra...)
		writeHTTPError(conn, http.StatusForbidden, "Forbidden")
		return
	}

	// Direct when no upstream proxy is configured, or when the target matches
	// no_proxy; otherwise tunnel through the upstream proxy.
	var upstream net.Conn
	if h.UpstreamProxy == "" || h.isNoProxy(hostname) {
		dialDirect := h.DirectDial
		if dialDirect == nil {
			dialDirect = GuardedDial
		}
		upstream, err = dialDirect(target)
		if err != nil {
			if errors.Is(err, ErrForbiddenAddress) {
				h.logDecision("BLOCKED", tool, token, target, DetailForbiddenAddress, profilePath, extra...)
				writeHTTPError(conn, http.StatusForbidden, "Forbidden")
				return
			}
			h.logDecision("ERROR", tool, token, target, fmt.Sprintf("dial_direct: %v", err), profilePath, extra...)
			writeHTTPError(conn, http.StatusBadGateway, "Bad Gateway")
			return
		}
		extra = append(extra, "route=direct", "peer="+upstream.RemoteAddr().String())
	} else {
		upstream, err = h.Dial(h.UpstreamProxy, target)
		if err != nil {
			h.logDecision("ERROR", tool, token, target, fmt.Sprintf("dial_upstream: %v", err), profilePath, extra...)
			writeHTTPError(conn, http.StatusBadGateway, "Bad Gateway")
			return
		}
		extra = append(extra, "route=upstream")
	}
	defer upstream.Close()

	// Tunnel established — log first, then send 200 and proxy raw bytes.
	// Revoking the run (Reap) closes the client side, which ends the tunnel.
	defer h.track(token, conn)()
	h.logDecision("ALLOWED", tool, token, target, "", profilePath, extra...)
	if _, err := fmt.Fprint(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	start := time.Now()
	out, in := tunnel(conn, upstream, br)
	h.logDecision("CLOSED", tool, token, target, "", "", fieldProto(policy.ProtoTCP),
		fmt.Sprintf("bytes_out=%d", out), fmt.Sprintf("bytes_in=%d", in), "duration="+fmtDuration(time.Since(start)))
}

// RequestHintHeader carries "METHOD /path" from pshield-bridge when it turned
// a plain-HTTP proxy request into this CONNECT. It is reported by code inside
// the sandbox, so it is logged as a hint (request=), never trusted.
const RequestHintHeader = "X-Pshield-Request"

// soleHeader returns the header's value if it is present exactly once, and ""
// otherwise.
func soleHeader(h http.Header, name string) string {
	if v := h.Values(name); len(v) == 1 {
		return v[0]
	}
	return ""
}

// splitTarget splits "host:port" and parses the port (1-65535).
func splitTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

// loadRules returns the parsed network.allow rules for one run, with the
// profile path for logging. The launcher's .network sidecar (post-include,
// post-workspace) is the run's whole policy, and a profile started by path
// has no installed YAML to look up; only without a sidecar does the tool
// YAML's list apply.
func (h *Handler) loadRules(tool, token string) ([]policy.NetRule, string, error) {
	profilePath := sandbox.ReadProfilePath(h.TokenDir, token)
	allow, err := sandbox.ReadNetworkPolicy(h.TokenDir, token)
	if errors.Is(err, fs.ErrNotExist) {
		var cfg *policy.Config
		cfg, profilePath, err = policy.Resolve(h.ConfigDir, h.ShareDir, tool)
		if err != nil {
			return nil, "", fmt.Errorf("policy_load: %v", err)
		}
		allow = cfg.Network.Allow
	} else if err != nil {
		// The sidecar's file name is the token: ReadNetworkPolicy's error
		// leaves the path out, so this detail cannot log it.
		return nil, profilePath, fmt.Errorf("network_sidecar: %v", err)
	}
	rules, err := policy.ParseNetRules(allow)
	if err != nil {
		return nil, profilePath, fmt.Errorf("network_rules: %v", err)
	}
	return rules, profilePath, nil
}

func fieldProto(proto string) string { return "proto=" + proto }

// quoteField quotes a log value (so spaces or quotes in it cannot forge
// fields), truncating it to max bytes first when max > 0.
func quoteField(v string, max int) string {
	if max > 0 && len(v) > max {
		v = v[:max]
	}
	return strconv.Quote(v)
}

// untrustedTool is a tool name as logged when it was not validated against
// a token file, so it is whatever the client sent: "-" when empty, bare when
// it could be a real tool's name and has nothing that could forge fields or
// lines, and quoted otherwise. A bare value therefore never starts with a
// quote, and a name that could be valid logs exactly as written.
func untrustedTool(tool string) string {
	switch {
	case tool == "":
		return "-"
	case tool == "-" || strings.ContainsAny(tool, ` /\.`) || strconv.Quote(tool) != `"`+tool+`"`:
		return quoteField(tool, 64)
	}
	return tool
}

// profileField is a profile path as logged: bare, as every installed profile
// is, unless a space or control character in it could forge fields or lines.
func profileField(p string) string {
	if strconv.Quote(p) == `"`+p+`"` && !strings.Contains(p, " ") {
		return p
	}
	return quoteField(p, 0)
}

func fmtDuration(d time.Duration) string {
	return d.Round(time.Millisecond).String()
}

// isNoProxy reports whether hostname should be dialled directly, bypassing the
// upstream proxy (SOCKS5 or HTTP). h.NoProxy is a comma-separated list whose
// entries may be exact hostnames, exact IPs, CIDRs, or dot-prefixed domain
// suffixes.
func (h *Handler) isNoProxy(hostname string) bool {
	if h.NoProxy == "" {
		return false
	}
	hostIP := net.ParseIP(hostname)
	for _, entry := range strings.Split(h.NoProxy, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		// CIDR range — only meaningful for IP targets.
		if strings.Contains(entry, "/") {
			if hostIP != nil {
				if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(hostIP) {
					return true
				}
			}
			continue
		}
		// Exact IP.
		if entryIP := net.ParseIP(entry); entryIP != nil {
			if hostIP != nil && hostIP.Equal(entryIP) {
				return true
			}
			continue
		}
		// Dot-prefixed suffix: ".example.com" matches "foo.example.com" and "example.com".
		if strings.HasPrefix(entry, ".") {
			suffix := strings.ToLower(entry)
			lh := strings.ToLower(hostname)
			if lh == suffix[1:] || strings.HasSuffix(lh, suffix) {
				return true
			}
			continue
		}
		// Exact hostname (case-insensitive).
		if strings.EqualFold(hostname, entry) {
			return true
		}
	}
	return false
}

// validateToken checks that the token file in TokenDir contains the expected tool name.
func (h *Handler) validateToken(token, tool string) bool {
	if token == "" || tool == "" {
		return false
	}
	// Prevent path traversal
	if strings.ContainsAny(token, `/\.`) || strings.ContainsAny(tool, `/\.`) {
		return false
	}
	data, err := os.ReadFile(filepath.Join(h.TokenDir, token))
	if err != nil || strings.TrimSpace(string(data)) != tool {
		return false
	}
	// Only while the pshield that registered it is alive (see Reap).
	return sandbox.LeaseHeld(h.TokenDir, token)
}

// logDecision writes one audit line:
//
//	DECISION tool= run= host= [detail=] [extra...] [profile=] ts=
//
// extra holds preformatted key=value fields (proto=, rule=, route=, peer=,
// request=, bytes_out=, ...). host= and detail= stay adjacent so existing
// greps keep working.
func (h *Handler) logDecision(decision, tool, token, host, detail, profile string, extra ...string) {
	ts := time.Now().UTC().Format(time.RFC3339)
	run := runID(token)
	msg := fmt.Sprintf("%s tool=%s run=%s host=%s", decision, tool, run, host)
	if detail != "" {
		msg += " detail=" + detail
	}
	for _, f := range extra {
		msg += " " + f
	}
	if profile != "" {
		msg += " profile=" + profileField(profile)
	}
	msg += " ts=" + ts
	h.Logger.Println(msg)
}

// runID is the run's public ID as logged (sandbox.LogRunID): the token
// itself is a secret and never logged. Empty when the request carried none.
func runID(token string) string {
	if token == "" {
		return ""
	}
	return sandbox.LogRunID(token)
}

// tunnel copies data bidirectionally between conn and upstream and returns
// the byte counts sent to (out) and received from (in) the target.
// br may contain bytes already buffered from the initial request read.
func tunnel(conn net.Conn, upstream net.Conn, br *bufio.Reader) (out, in int64) {
	done := make(chan struct{}, 2)

	go func() {
		out, _ = io.Copy(upstream, br)
		closeWrite(upstream)
		done <- struct{}{}
	}()

	go func() {
		in, _ = io.Copy(conn, upstream)
		closeWrite(conn)
		done <- struct{}{}
	}()

	<-done
	<-done
	return out, in
}

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if tc, ok := c.(halfCloser); ok {
		tc.CloseWrite() //nolint:errcheck
	} else {
		// Fallback for connections that don't support half-close (e.g. net.Pipe in tests).
		// Closing fully unblocks the peer goroutine.
		c.Close() //nolint:errcheck
	}
}

func writeHTTPError(conn net.Conn, code int, msg string) {
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\n\r\n", code, msg) //nolint:errcheck
}
