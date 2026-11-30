// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/zentic-software/pshield/internal/sandbox"
)

// busyLoopbackPorts reports which of ports something on the host's 127.0.0.1
// already accepts connections on. It must run before this run registers its
// forward_sandbox_to_host ports, or it can find this run's own listener.
//
// It connects rather than test-binds: a test bind holds the port for a
// moment, and a pshield-service bind for another run in that moment would
// fail and cost that run the port. A port another run already registered
// is not dialled, since forwardWarnings names that run anyway and the
// connection would reach its sandbox.
func busyLoopbackPorts(tokenDir string, ports []int) map[int]bool {
	claimed := map[int]bool{}
	if runs, err := sandbox.ListSandboxToHost(tokenDir); err == nil {
		for _, r := range runs {
			for _, p := range r.Ports {
				claimed[p] = true
			}
		}
	}
	busy := map[int]bool{}
	for _, p := range ports {
		if claimed[p] {
			continue
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), 200*time.Millisecond)
		if err == nil {
			c.Close() //nolint:errcheck
			busy[p] = true
		}
	}
	return busy
}

// forwardWarnings returns a warning for each of this run's
// forward_sandbox_to_host ports that it may not get on the host. runs is
// the registration list read after this run's own file was written, so it
// includes this run and every older one. pshield-service gives a port to the
// oldest registration listing it, and never to a younger one, even after
// the older run ends.
func forwardWarnings(token string, ports []int, busy map[int]bool, runs []sandbox.SandboxToHostRun) []string {
	self := -1
	for i, r := range runs {
		if r.Token == token {
			self = i
			break
		}
	}
	older := map[int]string{} // port -> the oldest earlier run listing it
	for _, r := range runs[:max(self, 0)] {
		for _, p := range r.Ports {
			if _, ok := older[p]; !ok {
				older[p] = r.Token
			}
		}
	}
	var warnings []string
	for _, p := range ports {
		if holder, ok := older[p]; ok {
			warnings = append(warnings, fmt.Sprintf(
				"forward_sandbox_to_host port %d is already forwarded by pshield run=%s, which started first: it is not forwarded for this run",
				p, sandbox.LogRunID(holder)))
		} else if busy[p] {
			warnings = append(warnings, fmt.Sprintf(
				"forward_sandbox_to_host port %d is already in use on the host's 127.0.0.1 by another process: it is not forwarded for this run",
				p))
		}
	}
	return warnings
}
