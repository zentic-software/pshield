// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package bridge

import (
	"net"
	"testing"
)

func udpAddr(ip string, port int) *net.UDPAddr {
	return &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
}

func TestUDPClient_LocksToFirstSource(t *testing.T) {
	c := NewUDPClient(net.ParseIP("127.0.0.1"), 0)
	if c.Addr() != nil {
		t.Fatal("no address before the first datagram")
	}
	if !c.Accept(udpAddr("127.0.0.1", 5000)) {
		t.Fatal("first datagram from the control IP rejected")
	}
	if !c.Accept(udpAddr("127.0.0.1", 5000)) {
		t.Error("same source rejected")
	}
	if c.Accept(udpAddr("127.0.0.1", 5001)) {
		t.Error("another port accepted after locking")
	}
	if got := c.Addr(); got.Port != 5000 {
		t.Errorf("Addr = %v", got)
	}
}

func TestUDPClient_RejectsOtherIP(t *testing.T) {
	c := NewUDPClient(net.ParseIP("127.0.0.1"), 0)
	if c.Accept(udpAddr("127.0.0.2", 5000)) {
		t.Error("datagram from another IP accepted")
	}
	if c.Addr() != nil {
		t.Error("a rejected datagram must not lock the association")
	}
}

func TestUDPClient_DeclaredPort(t *testing.T) {
	c := NewUDPClient(net.ParseIP("127.0.0.1"), 6000)
	if c.Accept(udpAddr("127.0.0.1", 5000)) {
		t.Error("undeclared port accepted")
	}
	if !c.Accept(udpAddr("127.0.0.1", 6000)) {
		t.Error("declared port rejected")
	}
}
