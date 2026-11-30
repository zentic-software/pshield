// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"

	"github.com/zentic-software/pshield/internal/httpproxy"
	"github.com/zentic-software/pshield/internal/socks5"
)

// runConnect implements `pshield-bridge connect HOST PORT`: it tunnels to
// HOST:PORT through the bridge named by ALL_PROXY (SOCKS5), or HTTPS_PROXY
// (HTTP CONNECT) when ALL_PROXY is unset, and relays the tunnel over
// stdin/stdout until the remote side closes it. The exit status is 0 on a
// clean relay, 1 when the tunnel cannot be opened (with the reason on
// stderr, e.g. a policy block).
func runConnect(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: pshield-bridge connect HOST PORT")
		return 2
	}
	target := net.JoinHostPort(args[0], args[1])

	conn, err := dialViaProxyEnv(target, getenv)
	if err != nil {
		if strings.Contains(err.Error(), "reply code 0x2") || strings.Contains(err.Error(), "403") {
			fmt.Fprintf(stderr, "pshield: connection to %s blocked by policy (see: journalctl --user -u pshield-service)\n", target)
		} else {
			fmt.Fprintf(stderr, "pshield: connection to %s failed: %v\n", target, err)
		}
		return 1
	}
	defer conn.Close()

	go func() {
		io.Copy(conn, stdin) //nolint:errcheck
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite() //nolint:errcheck
		}
	}()
	io.Copy(stdout, conn) //nolint:errcheck
	return 0
}

// dialViaProxyEnv opens a tunnel through the bridge using the proxy
// variables pshield sets in every sandbox (either spelling).
func dialViaProxyEnv(target string, getenv func(string) string) (net.Conn, error) {
	env := func(name string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return getenv(strings.ToLower(name))
	}
	if v := env("ALL_PROXY"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "socks5h" && u.Scheme != "socks5") || u.Host == "" {
			return nil, fmt.Errorf("ALL_PROXY %q is not a socks5h:// URL", v)
		}
		return socks5.Dial(u.Host, target)
	}
	if v := env("HTTPS_PROXY"); v != "" {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("HTTPS_PROXY %q is not a proxy URL", v)
		}
		return httpproxy.Dial(u.Host, target)
	}
	return nil, fmt.Errorf("neither ALL_PROXY nor HTTPS_PROXY is set (not inside a pshield sandbox?)")
}
