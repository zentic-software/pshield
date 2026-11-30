// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/socks5"
	"github.com/zentic-software/pshield/internal/udprelay"
)

// UDP relay limits. Associations are counted per run (token); destinations
// per association.
const (
	DefaultUDPIdleTimeout = 2 * time.Minute
	MaxUDPAssociations    = 64
	MaxUDPDestinations    = 256
)

// UDP-specific block details.
const (
	// DetailUDPNeedsDirectRoute: an upstream proxy is configured and the
	// target is not in no_proxy. Neither an HTTP nor (in general) a SOCKS
	// upstream carries UDP, and sending it around the upstream would quietly
	// bypass it, so the datagram is refused instead.
	DetailUDPNeedsDirectRoute     = "udp_requires_direct_route"
	DetailTooManyAssociations     = "too_many_associations"
	DetailTooManyDestinations     = "too_many_destinations"
	detailUnsolicitedReply        = "unsolicited_reply"
	defaultUDPHelloTimeout        = 10 * time.Second
	udpReplyWriteTimeout          = time.Second
	udpAssociationsKeyPlaceholder = "-"
)

// udpDest is one destination of an association, keyed by the address as the
// client named it (a hostname stays a hostname).
type udpDest struct {
	addr    socks5.Addr
	blocked string       // non-empty: block detail; datagrams are dropped
	peer    *net.UDPAddr // resolved once, so QUIC sees a stable address
	start   time.Time

	pktsOut, bytesOut, pktsIn, bytesIn int64
}

// HandleUDP serves one SOCKS5 UDP association arriving on udp.sock (see
// package udprelay for the protocol). Every datagram is checked against the
// run's udp:// rules; each destination is logged once (ALLOWED or BLOCKED)
// and summarised with a CLOSED line at the end. Replies are delivered only
// from (IP, port) pairs the association has sent to, so the host-side
// socket is never a way into the sandbox. Datagrams go out directly from the
// host: UDP to a target that would otherwise use the upstream proxy is
// refused (DetailUDPNeedsDirectRoute).
func (h *Handler) HandleUDP(conn net.Conn) {
	defer conn.Close()

	buf := make([]byte, udprelay.MaxMessage)
	conn.SetReadDeadline(time.Now().Add(defaultUDPHelloTimeout)) //nolint:errcheck
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	conn.SetReadDeadline(time.Time{}) //nolint:errcheck
	tool, token, err := udprelay.ParseHello(buf[:n])
	if err != nil || !h.validateToken(token, tool) {
		h.logDecision("BLOCKED", untrustedTool(tool), token, udpAssociationsKeyPlaceholder, "invalid_token", "", fieldProto(policy.ProtoUDP))
		conn.Write(udprelay.Refusal("invalid_token")) //nolint:errcheck
		return
	}
	rules, profilePath, err := h.loadRules(tool, token)
	if err != nil {
		h.logDecision("ERROR", tool, token, udpAssociationsKeyPlaceholder, err.Error(), profilePath, fieldProto(policy.ProtoUDP))
		conn.Write(udprelay.Refusal("policy_error")) //nolint:errcheck
		return
	}
	if !h.acquireUDP(token) {
		h.logDecision("BLOCKED", tool, token, udpAssociationsKeyPlaceholder, DetailTooManyAssociations, profilePath, fieldProto(policy.ProtoUDP))
		conn.Write(udprelay.Refusal(DetailTooManyAssociations)) //nolint:errcheck
		return
	}
	defer h.releaseUDP(token)

	listen := h.ListenUDP
	if listen == nil {
		listen = func() (net.PacketConn, error) { return net.ListenPacket("udp", ":0") }
	}
	pc, err := listen()
	if err != nil {
		h.logDecision("ERROR", tool, token, udpAssociationsKeyPlaceholder, fmt.Sprintf("udp_listen: %v", err), profilePath, fieldProto(policy.ProtoUDP))
		conn.Write(udprelay.Refusal("udp_listen")) //nolint:errcheck
		return
	}
	if _, err := conn.Write([]byte(udprelay.OK)); err != nil {
		pc.Close()
		return
	}

	defer h.track(token, conn)() // revoking the run (Reap) ends the association
	a := &udpAssociation{h: h, conn: conn, pc: pc, tool: tool, token: token, profile: profilePath,
		rules: rules, dests: map[string]*udpDest{}, byPeer: map[string]*udpDest{}}
	a.touch()
	idle := h.UDPIdleTimeout
	if idle <= 0 {
		idle = DefaultUDPIdleTimeout
	}

	replies := make(chan struct{})
	go func() {
		defer close(replies)
		a.relayReplies()
	}()
	a.relayRequests(buf, idle)
	pc.Close()
	<-replies
	a.summarise()
}

// udpAssociation is the state of one HandleUDP call.
type udpAssociation struct {
	h       *Handler
	conn    net.Conn
	pc      net.PacketConn
	tool    string
	token   string
	profile string
	rules   []policy.NetRule

	mu         sync.Mutex
	dests      map[string]*udpDest // by client-named address
	byPeer     map[string]*udpDest // by resolved ip:port, for replies
	lastActive time.Time
	limitHit   bool
	dropped    int64 // unsolicited replies
	// sendFailed/replyFailed: a send to a destination or a reply to the
	// bridge failed; the first failure of each kind is logged as ERROR.
	sendFailed, replyFailed bool
}

// failOnce logs an ERROR for the first failure of one kind in this
// association. A failed datagram is dropped, like any lost datagram, and the
// association goes on: one oversized or unroutable datagram must not end it.
func (a *udpAssociation) failOnce(flag *bool, host, detail string) {
	a.mu.Lock()
	first := !*flag
	*flag = true
	a.mu.Unlock()
	if first {
		a.h.logDecision("ERROR", a.tool, a.token, host, detail, a.profile, fieldProto(policy.ProtoUDP))
	}
}

// isClosed reports whether err means the connection itself is gone.
func isClosed(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)
}

func (a *udpAssociation) touch() {
	a.mu.Lock()
	a.lastActive = time.Now()
	a.mu.Unlock()
}

// relayRequests reads datagrams from the bridge until the connection closes
// or the association has been idle (both directions) for idle.
func (a *udpAssociation) relayRequests(buf []byte, idle time.Duration) {
	for {
		a.conn.SetReadDeadline(time.Now().Add(idle)) //nolint:errcheck
		n, err := a.conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				a.mu.Lock()
				quiet := time.Since(a.lastActive)
				a.mu.Unlock()
				if quiet < idle {
					continue // replies kept it alive
				}
			}
			return
		}
		addr, payload, err := socks5.ParseUDPDatagram(buf[:n])
		if err != nil {
			continue // the bridge forwards verbatim; a malformed datagram is the tool's own problem
		}
		d := a.dest(addr)
		if d == nil || d.blocked != "" {
			continue
		}
		if _, err := a.pc.WriteTo(payload, d.peer); err != nil {
			a.failOnce(&a.sendFailed, addr.String(), fmt.Sprintf("udp_send: %v (%d bytes)", err, len(payload)))
			continue
		}
		a.mu.Lock()
		d.pktsOut++
		d.bytesOut += int64(len(payload))
		a.lastActive = time.Now()
		a.mu.Unlock()
	}
}

// dest returns the state for addr, deciding and logging it on first use.
// It returns nil once the destination limit has been reached.
func (a *udpAssociation) dest(addr socks5.Addr) *udpDest {
	key := addr.String()
	a.mu.Lock()
	d, ok := a.dests[key]
	full := len(a.dests) >= MaxUDPDestinations
	a.mu.Unlock()
	if ok {
		return d
	}
	if full {
		a.mu.Lock()
		first := !a.limitHit
		a.limitHit = true
		a.mu.Unlock()
		if first {
			a.h.logDecision("BLOCKED", a.tool, a.token, key, DetailTooManyDestinations, a.profile, fieldProto(policy.ProtoUDP))
		}
		return nil
	}

	d = &udpDest{addr: addr, start: time.Now()}
	extra := []string{fieldProto(policy.ProtoUDP)}
	v := policy.CheckNet(a.rules, policy.ProtoUDP, addr.Host, addr.Port)
	switch {
	case !v.Allowed:
		d.blocked = v.Detail
	case a.h.UpstreamProxy != "" && !a.h.isNoProxy(addr.Host):
		d.blocked = DetailUDPNeedsDirectRoute
	default:
		extra = append(extra, "rule="+quoteField(v.Rule, 0))
		ip, err := a.h.resolveUDP(addr.Host)
		switch {
		case err != nil:
			d.blocked = "resolve"
			a.h.logDecision("ERROR", a.tool, a.token, key, fmt.Sprintf("resolve: %v", err), a.profile, extra...)
		case a.h.forbidden(ip):
			d.blocked = DetailForbiddenAddress
		default:
			d.peer = &net.UDPAddr{IP: ip, Port: addr.Port}
		}
	}

	a.mu.Lock()
	a.dests[key] = d
	if d.peer != nil {
		a.byPeer[d.peer.String()] = d
	}
	a.mu.Unlock()

	switch {
	case d.peer != nil:
		a.h.logDecision("ALLOWED", a.tool, a.token, key, "", a.profile, append(extra, "route=direct", "peer="+d.peer.String())...)
	case d.blocked != "resolve":
		a.h.logDecision("BLOCKED", a.tool, a.token, key, d.blocked, a.profile, extra...)
	}
	return d
}

// relayReplies forwards datagrams arriving at the host socket to the bridge,
// but only from peers this association has sent to.
func (a *udpAssociation) relayReplies() {
	b := make([]byte, 65535)
	out := make([]byte, 0, udprelay.MaxMessage)
	for {
		n, from, err := a.pc.ReadFrom(b)
		if err != nil {
			return
		}
		ua, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		key := (&net.UDPAddr{IP: normalizeIP(ua.IP), Port: ua.Port}).String()
		a.mu.Lock()
		d := a.byPeer[key]
		if d == nil {
			a.dropped++
			a.mu.Unlock()
			continue
		}
		d.pktsIn++
		d.bytesIn += int64(n)
		a.lastActive = time.Now()
		a.mu.Unlock()

		// The reply carries the address in the form the client used.
		out = socks5.AppendUDPDatagram(out[:0], d.addr, b[:n])
		a.conn.SetWriteDeadline(time.Now().Add(udpReplyWriteTimeout)) //nolint:errcheck
		if _, err := a.conn.Write(out); err != nil {
			if isClosed(err) {
				return
			}
			// A timeout means the bridge is not reading; also a drop.
			a.failOnce(&a.replyFailed, d.addr.String(), fmt.Sprintf("udp_reply: %v (%d bytes)", err, len(out)))
		}
	}
}

func (a *udpAssociation) summarise() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, d := range a.dests {
		if d.peer == nil {
			continue
		}
		a.h.logDecision("CLOSED", a.tool, a.token, key, "", "", fieldProto(policy.ProtoUDP),
			fmt.Sprintf("packets_out=%d", d.pktsOut), fmt.Sprintf("bytes_out=%d", d.bytesOut),
			fmt.Sprintf("packets_in=%d", d.pktsIn), fmt.Sprintf("bytes_in=%d", d.bytesIn),
			"duration="+fmtDuration(time.Since(d.start)))
	}
	if a.dropped > 0 {
		a.h.logDecision("DROPPED", a.tool, a.token, udpAssociationsKeyPlaceholder, detailUnsolicitedReply, "", fieldProto(policy.ProtoUDP),
			fmt.Sprintf("packets=%d", a.dropped))
	}
}

// resolveUDP resolves a destination once. IP literals are used as is.
func (h *Handler) resolveUDP(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return normalizeIP(ip), nil
	}
	resolve := h.Resolve
	if resolve == nil {
		resolve = func(host string) ([]net.IP, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	ips, err := resolve(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	return normalizeIP(ips[0]), nil
}

func (h *Handler) forbidden(ip net.IP) bool {
	if h.IsForbidden != nil {
		return h.IsForbidden(ip)
	}
	return ForbiddenIP(ip)
}

func (h *Handler) acquireUDP(token string) bool {
	h.udpMu.Lock()
	defer h.udpMu.Unlock()
	if h.udpCount == nil {
		h.udpCount = map[string]int{}
	}
	if h.udpCount[token] >= MaxUDPAssociations {
		return false
	}
	h.udpCount[token]++
	return true
}

func (h *Handler) releaseUDP(token string) {
	h.udpMu.Lock()
	defer h.udpMu.Unlock()
	if h.udpCount[token]--; h.udpCount[token] <= 0 {
		delete(h.udpCount, token)
	}
}

// normalizeIP returns the 4-byte form of IPv4 (and IPv4-mapped) addresses,
// so a reply from a dual-stack socket matches the address it was sent to.
func normalizeIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}
