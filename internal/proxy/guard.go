// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// DetailForbiddenAddress is the block detail for a target that is (or
// resolved to) an address pshield never dials on a sandbox's behalf.
const DetailForbiddenAddress = "forbidden_address"

// ErrForbiddenAddress is returned by GuardedDial (and the UDP relay) for a
// destination ForbiddenIP rejects.
var ErrForbiddenAddress = errors.New("forbidden destination address")

// ForbiddenIP reports whether ip is an address pshield-service must never
// reach for a sandbox, whatever network.allow says: the host's own loopback
// (which would let a sandbox reach every service on the workstation and
// sidestep forward_host_to_sandbox), unspecified and "this network"
// addresses, link-local unicast (including the 169.254.169.254 cloud
// metadata endpoint), and multicast/broadcast. IPv4-mapped IPv6 addresses
// are classified as their IPv4 form.
func ForbiddenIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 0 || v4.Equal(net.IPv4bcast) {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()
}

// GuardedDial dials a TCP target directly, refusing any address ForbiddenIP
// rejects. The check runs in the dialer's Control hook, on the address
// actually being connected to, so a hostname that resolves (or re-resolves)
// to a forbidden address cannot slip past a check done on an earlier lookup.
func GuardedDial(addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 30 * time.Second, Control: refuseForbidden}
	return d.Dial("tcp", addr)
}

func refuseForbidden(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || ForbiddenIP(ip) {
		return ErrForbiddenAddress
	}
	return nil
}
