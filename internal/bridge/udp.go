// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package bridge

import (
	"net"
	"sync"
)

// UDPClient decides which local datagrams belong to one SOCKS5 UDP
// association. RFC 1928 §7: the relay must drop datagrams from any address
// other than the client's. The client is identified by the IP of its TCP
// control connection, by the port it declared in UDP ASSOCIATE (0 means "not
// known yet"), and by the first datagram it sends, which locks the
// association to that exact source address. Replies go to the locked address.
type UDPClient struct {
	mu           sync.Mutex
	controlIP    net.IP
	declaredPort int
	locked       *net.UDPAddr
}

// NewUDPClient starts an association for a control connection from controlIP
// whose UDP ASSOCIATE request declared declaredPort.
func NewUDPClient(controlIP net.IP, declaredPort int) *UDPClient {
	return &UDPClient{controlIP: controlIP, declaredPort: declaredPort}
}

// Accept reports whether a datagram from addr belongs to this association,
// locking the association to addr on the first accepted datagram.
func (c *UDPClient) Accept(addr *net.UDPAddr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !addr.IP.Equal(c.controlIP) {
		return false
	}
	if c.declaredPort != 0 && addr.Port != c.declaredPort {
		return false
	}
	if c.locked == nil {
		c.locked = &net.UDPAddr{IP: addr.IP, Port: addr.Port}
		return true
	}
	return c.locked.Port == addr.Port && c.locked.IP.Equal(addr.IP)
}

// Addr returns the locked client address, or nil before its first datagram.
func (c *UDPClient) Addr() *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.locked
}
