// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package socks5

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
)

func greeting(methods ...byte) []byte {
	return append([]byte{0x05, byte(len(methods))}, methods...)
}

func connectReq(atyp byte, addr []byte, port uint16) []byte {
	b := []byte{0x05, 0x01, 0x00, atyp}
	b = append(b, addr...)
	return append(b, byte(port>>8), byte(port))
}

func domain(name string) []byte {
	return append([]byte{byte(len(name))}, name...)
}

func TestReadConnect_Targets(t *testing.T) {
	cases := []struct {
		name string
		req  []byte
		want string
	}{
		{"domain", connectReq(0x03, domain("db.example.internal"), 5432), "db.example.internal:5432"},
		{"ipv4", connectReq(0x01, []byte{192, 168, 8, 5}, 22), "192.168.8.5:22"},
		{"ipv6", connectReq(0x04, net.ParseIP("2001:db8::1"), 443), "[2001:db8::1]:443"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := bytes.NewReader(append(greeting(0x02, 0x00), c.req...))
			var out bytes.Buffer
			got, err := ReadRequest(in, &out)
			if err != nil {
				t.Fatalf("ReadRequest: %v", err)
			}
			if got.Cmd != CmdConnect || got.Target != c.want {
				t.Errorf("request = %+v, want CONNECT %q", got, c.want)
			}
			if !bytes.Equal(out.Bytes(), []byte{0x05, 0x00}) {
				t.Errorf("method selection = %x, want 0500", out.Bytes())
			}
		})
	}
}

func TestReadConnect_Refusals(t *testing.T) {
	cases := []struct {
		name  string
		in    []byte
		reply []byte // bytes the server must send before giving up
	}{
		{"auth only", greeting(0x02), []byte{0x05, 0xFF}},
		{"bind", append(greeting(0x00), 0x05, 0x02, 0x00, 0x01, 1, 2, 3, 4, 0, 80),
			[]byte{0x05, 0x00, 0x05, ReplyCommandNotSupported}},
		{"unknown atyp", append(greeting(0x00), 0x05, 0x01, 0x00, 0x09),
			[]byte{0x05, 0x00, 0x05, ReplyAddressNotSupported}},
		// A CRLF in the hostname would end up in the CONNECT request line.
		{"crlf in domain", append(greeting(0x00), connectReq(0x03, domain("a\r\nX-Pshield-Token: x"), 443)...),
			[]byte{0x05, 0x00, 0x05, ReplyAddressNotSupported}},
		{"space in domain", append(greeting(0x00), connectReq(0x03, domain("a b"), 443)...),
			[]byte{0x05, 0x00, 0x05, ReplyAddressNotSupported}},
		{"colon in domain", append(greeting(0x00), connectReq(0x03, domain("a:1"), 443)...),
			[]byte{0x05, 0x00, 0x05, ReplyAddressNotSupported}},
		{"empty domain", append(greeting(0x00), connectReq(0x03, domain(""), 443)...),
			[]byte{0x05, 0x00, 0x05, ReplyAddressNotSupported}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			_, err := ReadRequest(bytes.NewReader(c.in), &out)
			if !errors.Is(err, ErrHandled) {
				t.Fatalf("err = %v, want ErrHandled", err)
			}
			if !bytes.HasPrefix(out.Bytes(), c.reply) {
				t.Errorf("sent %x, want prefix %x", out.Bytes(), c.reply)
			}
		})
	}
}

func TestReadConnect_ProtocolErrors(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"socks4", []byte{0x04, 0x01, 0x00, 0x50, 1, 2, 3, 4, 0}},
		{"truncated greeting", []byte{0x05}},
		{"truncated request", append(greeting(0x00), 0x05, 0x01)},
		{"truncated port", append(greeting(0x00), 0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ReadRequest(bytes.NewReader(c.in), &bytes.Buffer{})
			if err == nil || errors.Is(err, ErrHandled) {
				t.Errorf("err = %v, want a protocol error", err)
			}
		})
	}
}

// The package's own client must interoperate with the server side.
func TestReadConnect_ClientRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := ReadRequest(conn, conn)
		if err != nil {
			got <- "error: " + err.Error()
			return
		}
		got <- req.Target
		WriteReply(conn, ReplyNotAllowed) //nolint:errcheck
	}()

	_, err = Dial(ln.Addr().String(), "registry.example.com:443")
	if err == nil || !strings.Contains(err.Error(), "reply code 0x2") {
		t.Errorf("Dial err = %v, want reply code 0x2", err)
	}
	if target := <-got; target != "registry.example.com:443" {
		t.Errorf("server saw %q", target)
	}
}

func TestReadRequest_UDPAssociate(t *testing.T) {
	in := bytes.NewReader(append(greeting(0x00), connectReqCmd(0x03, 0x01, []byte{0, 0, 0, 0}, 0)...))
	var out bytes.Buffer
	req, err := ReadRequest(in, &out)
	if err != nil {
		t.Fatal(err)
	}
	if req.Cmd != CmdUDPAssociate || req.Target != "0.0.0.0:0" {
		t.Errorf("request = %+v", req)
	}
}

func connectReqCmd(cmd, atyp byte, addr []byte, port uint16) []byte {
	b := []byte{0x05, cmd, 0x00, atyp}
	b = append(b, addr...)
	return append(b, byte(port>>8), byte(port))
}

func TestUDPDatagram_RoundTrip(t *testing.T) {
	for _, a := range []Addr{
		{Host: "dns.example.internal", Port: 53, Domain: true},
		{Host: "10.0.0.5", Port: 443},
		{Host: "2001:db8::1", Port: 4433},
	} {
		b := AppendUDPDatagram(nil, a, []byte("payload"))
		got, payload, err := ParseUDPDatagram(b)
		if err != nil {
			t.Fatalf("%+v: %v", a, err)
		}
		if got != a || string(payload) != "payload" {
			t.Errorf("round trip %+v = %+v %q", a, got, payload)
		}
	}
}

func TestUDPDatagram_Wire(t *testing.T) {
	got := AppendUDPDatagram(nil, Addr{Host: "1.2.3.4", Port: 53}, []byte{0xAA})
	want := []byte{0, 0, 0, 0x01, 1, 2, 3, 4, 0, 53, 0xAA}
	if !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}

func TestParseUDPDatagram_Rejects(t *testing.T) {
	cases := map[string][]byte{
		"short":        {0, 0, 0},
		"fragmented":   {0, 0, 1, 0x01, 1, 2, 3, 4, 0, 53},
		"bad atyp":     {0, 0, 0, 0x09, 1, 2, 3, 4, 0, 53},
		"crlf domain":  append(append([]byte{0, 0, 0, 0x03, 3}, "a\r\n"...), 0, 53),
		"truncated":    {0, 0, 0, 0x01, 1, 2},
		"port zero":    {0, 0, 0, 0x01, 1, 2, 3, 4, 0, 0},
		"empty domain": {0, 0, 0, 0x03, 0, 0, 53},
	}
	for name, b := range cases {
		if _, _, err := ParseUDPDatagram(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWriteReplyAddr(t *testing.T) {
	var out bytes.Buffer
	if err := WriteReplyAddr(&out, Addr{Host: "127.0.0.1", Port: 40000}); err != nil {
		t.Fatal(err)
	}
	want := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x9c, 0x40}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("got %x, want %x", out.Bytes(), want)
	}
}
