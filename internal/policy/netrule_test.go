// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"strings"
	"testing"
)

func TestParseNetRule_Valid(t *testing.T) {
	for _, entry := range []string{
		"tcp://*.npmjs.org:443",
		"tcp://*.npmjs.org:[80,443]",
		"tcp://*.npmjs.org:*",
		"tcp://dev.example.internal:[3000,8000-8100]",
		"udp://dns.example.internal:53",
		"tcp://1.2.3.4:22",
		"tcp://10.0.0.0/8:[22, 443]",
		"tcp://[2001:db8::1]:443",
		"udp://[2001:db8::/32]:[53,443]",
		"tcp://localhost:65535",
		// Defaults: no scheme means TCP, no port on TCP means 443.
		"*.npmjs.org",
		"example.com:8443",
		"tcp://example.com",
		"10.0.0.0/8",
		"2001:db8::1",
		"2001:db8::/32",
		"tcp://[2001:db8::1]",
		"[2001:db8::1]:22",
	} {
		if _, err := ParseNetRule(entry); err != nil {
			t.Errorf("ParseNetRule(%q): %v", entry, err)
		}
	}
}

func TestParseNetRule_Invalid(t *testing.T) {
	cases := []struct {
		entry, wantErr string
	}{
		{"http://example.com:80", "unknown scheme"},
		{"https://example.com", "unknown scheme"},
		{"udp://dns.example.com", "udp:// entry needs a port"},
		{"udp://[2001:db8::1]", "udp:// entry needs a port"},
		{"udp://10.0.0.0/8", "udp:// entry needs a port"},
		{"tcp://example.com:", "empty port"},
		{"example.com:", "empty port"},
		{"tcp://:443", "empty host"},
		{"tcp://example.com:0", "1-65535"},
		{"tcp://example.com:65536", "1-65535"},
		{"tcp://example.com:https", "1-65535"},
		{"tcp://example.com:[80,443", "unterminated port list"},
		{"tcp://example.com:[]", "empty port"},
		{"tcp://example.com:[443-80]", "reversed"},
		{"tcp://a:b:443", "must be in brackets"},
		{"tcp://[2001:db8::1]x", "unexpected"},
		{"tcp://[example.com]:443", "only for IPv6"},
		{"tcp://[2001:db8::1:443", "unterminated"},
		{"tcp://10.0.0.0/33:443", "invalid CIDR"},
		{"tcp://exa mple.com:443", "whitespace"},
		{"tcp://[a-:443", "unterminated"},
		{"tcp://a[:443", "invalid host glob"},
	}
	for _, c := range cases {
		_, err := ParseNetRule(c.entry)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("ParseNetRule(%q) err = %v, want containing %q", c.entry, err, c.wantErr)
		}
	}
}

func TestCheckNet(t *testing.T) {
	rules, err := ParseNetRules([]string{
		"tcp://*.npmjs.org:443",
		"tcp://registry.example.internal:8443",
		"tcp://*.example.internal:22",
		"tcp://web.example.internal:[80,443]",
		"tcp://dev.example.internal:[3000,8000-8100]",
		"tcp://any.example.internal:*",
		"udp://dns.example.internal:53",
		"tcp://dns.example.internal:53",
		"tcp://192.168.8.0/24:22",
		"tcp://1.2.3.4:443",
		"udp://[2001:db8::/32]:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		proto, host string
		port        int
		want        NetVerdict
	}{
		{"tcp", "registry.npmjs.org", 443, NetVerdict{Allowed: true, Rule: "tcp://*.npmjs.org:443"}},
		{"tcp", "registry.npmjs.org", 80, NetVerdict{Detail: DetailPortNotAllowed}},
		{"tcp", "npmjs.org", 443, NetVerdict{Detail: DetailNotInAllowlist}},
		{"tcp", "evil.npmjs.org.attacker.example", 443, NetVerdict{Detail: DetailNotInAllowlist}},
		{"tcp", "Registry.NPMJS.org.", 443, NetVerdict{Allowed: true, Rule: "tcp://*.npmjs.org:443"}},
		{"tcp", "registry.example.internal", 8443, NetVerdict{Allowed: true, Rule: "tcp://registry.example.internal:8443"}},
		// The 22 wildcard matches the registry too, so 443 is a port (not host) miss.
		{"tcp", "registry.example.internal", 443, NetVerdict{Detail: DetailPortNotAllowed}},
		{"tcp", "node1.example.internal", 22, NetVerdict{Allowed: true, Rule: "tcp://*.example.internal:22"}},
		{"tcp", "web.example.internal", 80, NetVerdict{Allowed: true, Rule: "tcp://web.example.internal:[80,443]"}},
		{"tcp", "dev.example.internal", 8050, NetVerdict{Allowed: true, Rule: "tcp://dev.example.internal:[3000,8000-8100]"}},
		{"tcp", "dev.example.internal", 8101, NetVerdict{Detail: DetailPortNotAllowed}},
		{"tcp", "any.example.internal", 1, NetVerdict{Allowed: true, Rule: "tcp://any.example.internal:*"}},
		// Protocol is part of the match: a TCP entry never allows UDP.
		{"udp", "dns.example.internal", 53, NetVerdict{Allowed: true, Rule: "udp://dns.example.internal:53"}},
		{"tcp", "dns.example.internal", 53, NetVerdict{Allowed: true, Rule: "tcp://dns.example.internal:53"}},
		{"udp", "node1.example.internal", 22, NetVerdict{Detail: DetailNotInAllowlist}},
		{"udp", "registry.npmjs.org", 443, NetVerdict{Detail: DetailNotInAllowlist}},
		// CIDR/IP entries match only IP literals.
		{"tcp", "192.168.8.5", 22, NetVerdict{Allowed: true, Rule: "tcp://192.168.8.0/24:22"}},
		{"tcp", "192.168.9.5", 22, NetVerdict{Detail: DetailNotInAllowlist}},
		{"tcp", "1.2.3.4", 443, NetVerdict{Allowed: true, Rule: "tcp://1.2.3.4:443"}},
		{"tcp", "1.2.3.5", 443, NetVerdict{Detail: DetailNotInAllowlist}},
		{"udp", "2001:db8::7", 443, NetVerdict{Allowed: true, Rule: "udp://[2001:db8::/32]:443"}},
		{"udp", "2001:db9::7", 443, NetVerdict{Detail: DetailNotInAllowlist}},
		// A hostname is never matched against IP entries, nor an IP against globs.
		{"tcp", "::1", 443, NetVerdict{Detail: DetailNotInAllowlist}},
	}
	for _, c := range cases {
		if got := CheckNet(rules, c.proto, c.host, c.port); got != c.want {
			t.Errorf("CheckNet(%s, %s, %d) = %+v, want %+v", c.proto, c.host, c.port, got, c.want)
		}
	}
}

func TestCheckNet_GlobDoesNotMatchIP(t *testing.T) {
	rules, _ := ParseNetRules([]string{"tcp://*:443"})
	if CheckNet(rules, ProtoTCP, "1.2.3.4", 443).Allowed {
		t.Error("a hostname glob must not match an IP literal")
	}
	if !CheckNet(rules, ProtoTCP, "example.com", 443).Allowed {
		t.Error("tcp://*:443 should match any hostname on 443")
	}
}

// Entries without a scheme are TCP and TCP entries without a port allow 443
// only.
func TestCheckNet_Defaults(t *testing.T) {
	rules, err := ParseNetRules([]string{
		"*.npmjs.org",
		"tcp://registry.example.internal",
		"git.example.internal:22",
		"10.0.0.0/8",
		"2001:db8::1",
		"[2001:db8::2]:8443",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		proto, host string
		port        int
		allowed     bool
	}{
		{"tcp", "registry.npmjs.org", 443, true},
		{"tcp", "registry.npmjs.org", 80, false},
		{"udp", "registry.npmjs.org", 443, false}, // no scheme means TCP, never UDP
		{"tcp", "registry.example.internal", 443, true},
		{"tcp", "registry.example.internal", 8443, false},
		{"tcp", "git.example.internal", 22, true},
		{"tcp", "git.example.internal", 443, false}, // an explicit port replaces the default
		{"tcp", "10.1.2.3", 443, true},
		{"tcp", "10.1.2.3", 22, false},
		{"tcp", "2001:db8::1", 443, true},
		{"tcp", "2001:db8::2", 8443, true},
		{"tcp", "2001:db8::2", 443, false},
	}
	for _, c := range cases {
		if got := CheckNet(rules, c.proto, c.host, c.port); got.Allowed != c.allowed {
			t.Errorf("CheckNet(%s, %s, %d) = %+v, want allowed=%v", c.proto, c.host, c.port, got, c.allowed)
		}
	}
}

func TestValidHost(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61) // 4 labels, 253 bytes
	for _, c := range []struct {
		host string
		want bool
	}{
		{"registry.npmjs.org", true},
		{"Registry.NPMJS.org.", true},
		{"_dmarc.example.com", true},
		{"localhost", true},
		{"1.2.3.4", true},
		{"2001:db8::1", true},
		{label63 + ".example.com", true},
		{name253, true},
		{name253 + ".", true},
		{"", false},
		{".", false},
		{name253 + "b", false},
		{strings.Repeat("a", 64) + ".example.com", false},
		{"a..example.com", false},
		{".example.com", false},
		{"evil.example;x.example.com", false},
		{"evil.example%2f.example.com", false},
		{"evil.example x.example.com", false},
		{"fe80::1%eth0", false},
	} {
		if got := ValidHost(c.host); got != c.want {
			t.Errorf("ValidHost(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// A glob's * matches any byte, so an overlong or malformed name can match an
// allowed pattern. CheckNet refuses it first: through an upstream SOCKS5
// proxy, this 264-byte name would arrive as "bad.test" with port "XY".
func TestSec_CheckNetRefusesInvalidHost(t *testing.T) {
	rules, err := ParseNetRules([]string{"tcp://*.npmjs.org:443", "udp://*.npmjs.org:443"})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"bad.testXY" + strings.Repeat("a", 246) + ".npmjs.org",
		"evil.example;x.npmjs.org",
		"evil.example:22.npmjs.org",
	} {
		for _, proto := range []string{ProtoTCP, ProtoUDP} {
			if got := CheckNet(rules, proto, host, 443); got != (NetVerdict{Detail: DetailInvalidHost}) {
				t.Errorf("CheckNet(%s, %q) = %+v, want %s", proto, host, got, DetailInvalidHost)
			}
		}
	}
}
