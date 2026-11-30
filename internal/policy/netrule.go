// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
)

// Network protocols an allow entry can name.
const (
	ProtoTCP = "tcp"
	ProtoUDP = "udp"
)

// Block details reported by Check (and logged by pshield-service).
const (
	DetailNotInAllowlist = "not_in_allowlist" // no entry for this protocol matches the host
	DetailPortNotAllowed = "port_not_allowed" // an entry matches the host, but none allows the port
	DetailInvalidHost    = "invalid_host"     // the target is neither an IP literal nor a valid hostname
)

// NetRule is one parsed network.allow entry:
//
//	*.npmjs.org                    no scheme: TCP; no port: 443
//	tcp://registry.example.internal  no port: 443
//	example.com:8443               one port
//	tcp://*.npmjs.org:[80,443]     port list
//	tcp://dev.example:[3000,8000-8100]  list with a range
//	tcp://*.npmjs.org:*            any port
//	udp://10.0.0.0/8:53            UDP: the port is required
//	2001:db8::1, 10.0.0.0/8        bare IP or CIDR (TCP 443)
//	tcp://[2001:db8::1]:443        IPv6 with a port (brackets required)
//	udp://[2001:db8::/32]:[53,443] IPv6 CIDR
//
// An entry without a scheme is TCP, and a TCP entry without a port allows
// 443 only.
// UDP has no such default, so a udp:// entry must name its ports. A TCP entry
// never allows UDP. Hostname globs use path.Match semantics against the
// lowercased hostname with any trailing dot removed. IP and CIDR entries match
// only IP-literal targets; a hostname is never resolved for matching.
type NetRule struct {
	Raw     string // the entry as written (logged as rule=)
	Proto   string // ProtoTCP or ProtoUDP
	host    string // lowercased glob; empty for IP/CIDR entries
	ip      net.IP
	cidr    *net.IPNet
	anyPort bool
	ports   []portRange
}

type portRange struct{ lo, hi int }

// DefaultTCPPort is the port of a TCP entry that names none.
const DefaultTCPPort = "443"

// ParseNetRule parses and validates one allow entry.
func ParseNetRule(entry string) (NetRule, error) {
	r := NetRule{Raw: entry, Proto: ProtoTCP}
	rest := entry
	if scheme, after, ok := strings.Cut(entry, "://"); ok {
		switch scheme {
		case ProtoTCP, ProtoUDP:
			r.Proto = scheme
		default:
			return r, fmt.Errorf("%q: unknown scheme %q (want tcp://, udp://, or none for TCP)", entry, scheme+"://")
		}
		rest = after
	}

	var host, portSpec string
	hasPort := false
	switch {
	case strings.Contains(rest, ":") && isIPOrCIDR(rest):
		// A bare IPv6 address or CIDR: no port (it would need brackets).
		host = rest
	case strings.HasPrefix(rest, "["):
		end := strings.Index(rest, "]")
		if end < 0 {
			return r, fmt.Errorf("%q: unterminated '[' in IPv6 host", entry)
		}
		host = rest[1:end]
		switch after := rest[end+1:]; {
		case after == "":
		case strings.HasPrefix(after, ":"):
			portSpec, hasPort = after[1:], true
		default:
			return r, fmt.Errorf("%q: unexpected %q after the IPv6 host", entry, after)
		}
		if !strings.Contains(host, ":") {
			return r, fmt.Errorf("%q: brackets are only for IPv6 addresses", entry)
		}
	default:
		host = rest
		if i := strings.LastIndex(rest, ":"); i >= 0 {
			host, portSpec, hasPort = rest[:i], rest[i+1:], true
		}
		if strings.Contains(host, ":") {
			return r, fmt.Errorf("%q: an IPv6 address with a port must be in brackets, e.g. %q", entry, "tcp://["+host+"]:443")
		}
	}
	if host == "" {
		return r, fmt.Errorf("%q: empty host", entry)
	}
	if !hasPort {
		if r.Proto == ProtoUDP {
			return r, fmt.Errorf("%q: a udp:// entry needs a port (there is no default), e.g. %q", entry, entry+":53")
		}
		portSpec = DefaultTCPPort
	}

	switch {
	case strings.Contains(host, "/"):
		_, cidr, err := net.ParseCIDR(host)
		if err != nil {
			return r, fmt.Errorf("%q: invalid CIDR %q", entry, host)
		}
		r.cidr = cidr
	case net.ParseIP(host) != nil:
		r.ip = net.ParseIP(host)
	default:
		if strings.ContainsAny(host, " \t\r\n") {
			return r, fmt.Errorf("%q: host contains whitespace", entry)
		}
		h := NormalizeHost(host)
		if _, err := path.Match(h, ""); err != nil {
			return r, fmt.Errorf("%q: invalid host glob %q: %w", entry, host, err)
		}
		r.host = h
	}

	if err := r.parsePorts(portSpec); err != nil {
		return r, fmt.Errorf("%q: %w", entry, err)
	}
	return r, nil
}

func isIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func (r *NetRule) parsePorts(spec string) error {
	if spec == "*" {
		r.anyPort = true
		return nil
	}
	items := []string{spec}
	if strings.HasPrefix(spec, "[") {
		if !strings.HasSuffix(spec, "]") {
			return fmt.Errorf("unterminated port list %q", spec)
		}
		items = strings.Split(spec[1:len(spec)-1], ",")
	}
	for _, item := range items {
		item = strings.TrimSpace(item)
		loS, hiS, isRange := strings.Cut(item, "-")
		if !isRange {
			hiS = loS
		}
		lo, err := parsePort(loS)
		if err != nil {
			return err
		}
		hi, err := parsePort(hiS)
		if err != nil {
			return err
		}
		if lo > hi {
			return fmt.Errorf("port range %q is reversed", item)
		}
		r.ports = append(r.ports, portRange{lo, hi})
	}
	return nil
}

func parsePort(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port (use a number, a [list], or *)")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q must be 1-65535", s)
	}
	return n, nil
}

// NormalizeHost lowercases a hostname and removes one trailing dot, so
// "Registry.NPMJS.org." matches the same entries as "registry.npmjs.org".
func NormalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// ValidHost reports whether host is an IP literal or a hostname DNS can
// carry: at most 253 bytes without its one trailing dot, labels of 1-63
// letters, digits, '-', or '_'. A glob's * crosses dots and matches any
// byte, so without this check an allowed pattern would admit a name that an
// upstream proxy reads differently: SOCKS5 sends the length in one byte, and
// a 264-byte name that matches *.npmjs.org arrives as its first 8 bytes.
func ValidHost(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	name := strings.TrimSuffix(host, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			if !hostnameByte(label[i]) {
				return false
			}
		}
	}
	return true
}

func hostnameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

// matchHost reports whether the entry's host part matches host, which is a
// bare hostname or IP literal (no brackets, no port).
func (r NetRule) matchHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		switch {
		case r.cidr != nil:
			return r.cidr.Contains(ip)
		case r.ip != nil:
			return r.ip.Equal(ip)
		}
		return false
	}
	if r.host == "" {
		return false
	}
	ok, _ := path.Match(r.host, NormalizeHost(host))
	return ok
}

func (r NetRule) matchPort(port int) bool {
	if r.anyPort {
		return true
	}
	for _, pr := range r.ports {
		if port >= pr.lo && port <= pr.hi {
			return true
		}
	}
	return false
}

// ParseNetRules parses every entry, returning the first error.
func ParseNetRules(entries []string) ([]NetRule, error) {
	rules := make([]NetRule, 0, len(entries))
	for _, e := range entries {
		r, err := ParseNetRule(e)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// NetVerdict is the outcome of CheckNet.
type NetVerdict struct {
	Allowed bool
	Rule    string // the matching entry as written, when Allowed
	Detail  string // DetailNotInAllowlist, DetailPortNotAllowed, or DetailInvalidHost, when not Allowed
}

// CheckNet decides whether proto://host:port is allowed by rules. host is a
// bare hostname or IP literal. The first matching entry wins (rule= in the
// log); when some entry matches the protocol and host but none the port, the
// detail is port_not_allowed rather than not_in_allowlist. A host that fails
// ValidHost is refused before any entry is tried.
func CheckNet(rules []NetRule, proto, host string, port int) NetVerdict {
	if !ValidHost(host) {
		return NetVerdict{Detail: DetailInvalidHost}
	}
	hostMatched := false
	for _, r := range rules {
		if r.Proto != proto || !r.matchHost(host) {
			continue
		}
		if r.matchPort(port) {
			return NetVerdict{Allowed: true, Rule: r.Raw}
		}
		hostMatched = true
	}
	if hostMatched {
		return NetVerdict{Detail: DetailPortNotAllowed}
	}
	return NetVerdict{Detail: DetailNotInAllowlist}
}
