// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/httpproxy"
	"github.com/zentic-software/pshield/internal/socks5"
	"github.com/zentic-software/pshield/tests/integration/pattern"
)

// dialVia opens a tunnel to target through the bridge, as an HTTP CONNECT
// via $HTTP_PROXY ("http") or a SOCKS5 CONNECT via $ALL_PROXY ("socks").
func dialVia(via, target string) (net.Conn, error) {
	switch via {
	case "http":
		u, err := url.Parse(os.Getenv("HTTP_PROXY"))
		if err != nil {
			return nil, err
		}
		return httpproxy.Dial(u.Host, target)
	case "socks":
		u, err := url.Parse(os.Getenv("ALL_PROXY"))
		if err != nil {
			return nil, err
		}
		return socks5.Dial(u.Host, target)
	}
	return nil, fmt.Errorf("unknown via %q (want http or socks)", via)
}

// echoTransfer sends n bytes of pattern seed through conn (the far end is
// an echo server), half-closes, reads the echo until EOF, and checks length
// and digest. Upload and download run concurrently.
func echoTransfer(conn net.Conn, seed uint64, n int64) error {
	upErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, pattern.New(seed, n))
		if cw, ok := conn.(interface{ CloseWrite() error }); ok && err == nil {
			err = cw.CloseWrite()
		}
		upErr <- err
	}()
	h := sha256.New()
	got, err := io.Copy(h, conn)
	if err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if err := <-upErr; err != nil {
		return fmt.Errorf("upload: %w", err)
	}
	if got != n {
		return fmt.Errorf("echoed %d bytes, sent %d", got, n)
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != pattern.SHA256(seed, n) {
		return fmt.Errorf("echo digest %s does not match what was sent", sum)
	}
	return nil
}

// runBulk: probe bulk http|socks <host:port> <MiB>
func runBulk(args []string) {
	if len(args) != 3 {
		fail("probe bulk: usage: probe bulk http|socks <host:port> <MiB>")
	}
	mib, _ := strconv.Atoi(args[2])
	n := int64(mib) << 20
	conn, err := dialVia(args[0], args[1])
	if err != nil {
		fail("probe bulk: dial %s via %s: %v", args[1], args[0], err)
	}
	defer conn.Close()
	start := time.Now()
	if err := echoTransfer(conn, 1, n); err != nil {
		fail("probe bulk: %v", err)
	}
	fmt.Printf("probe bulk: OK   via=%s bytes=%d in %s\n", args[0], n, time.Since(start).Round(time.Millisecond))
}

// runParallel: probe parallel http|socks <host:port> <connections> <KiB each>
func runParallel(args []string) {
	if len(args) != 4 {
		fail("probe parallel: usage: probe parallel http|socks <host:port> <connections> <KiB>")
	}
	conns, _ := strconv.Atoi(args[2])
	kib, _ := strconv.Atoi(args[3])
	n := int64(kib) << 10
	var wg sync.WaitGroup
	errs := make(chan error, conns)
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			conn, err := dialVia(args[0], args[1])
			if err != nil {
				errs <- fmt.Errorf("conn %d: dial: %w", i, err)
				return
			}
			defer conn.Close()
			if err := echoTransfer(conn, uint64(i)+100, n); err != nil {
				errs <- fmt.Errorf("conn %d: %w", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	failed := 0
	for err := range errs {
		fmt.Fprintf(os.Stderr, "probe parallel: FAIL %v\n", err)
		failed++
	}
	if failed > 0 {
		os.Exit(1)
	}
	fmt.Printf("probe parallel: OK   via=%s connections=%d bytes_each=%d\n", args[0], conns, n)
}

// runHTTPEcho: probe http-echo <url> <MiB> — POSTs a chunked body of the
// given size through $HTTP_PROXY (plain HTTP) and checks the echoed body.
func runHTTPEcho(args []string) {
	if len(args) != 2 {
		fail("probe http-echo: usage: probe http-echo <url> <MiB>")
	}
	mib, _ := strconv.Atoi(args[1])
	n := int64(mib) << 20
	// An io.Reader of unknown length makes net/http send a chunked body.
	body := struct{ io.Reader }{pattern.New(7, n)}
	req, err := http.NewRequest(http.MethodPost, args[0], body)
	if err != nil {
		fail("probe http-echo: %v", err)
	}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	resp, err := client.Do(req)
	if err != nil {
		fail("probe http-echo: POST %s: %v", args[0], err)
	}
	defer resp.Body.Close()
	h := sha256.New()
	got, err := io.Copy(h, resp.Body)
	if err != nil || resp.StatusCode != 200 {
		fail("probe http-echo: status %d, read %d bytes, %v", resp.StatusCode, got, err)
	}
	if got != n || hex.EncodeToString(h.Sum(nil)) != pattern.SHA256(7, n) {
		fail("probe http-echo: echoed %d bytes (sent %d), digest mismatch", got, n)
	}
	fmt.Printf("probe http-echo: OK   bytes=%d\n", n)
}

// runUDPBurst: probe udp-burst <host:port> <count> <size> <max-loss-%>
//
// One SOCKS5 UDP association (like a QUIC connection): count datagrams of
// size bytes, paced to about 64 KiB in flight, each carrying a sequence number and a
// fill byte derived from it; the test's echo server returns them. Echoes are
// checked for content, and loss above max-loss-% fails (loopback UDP may drop
// a little under load).
func runUDPBurst(args []string) {
	if len(args) != 4 {
		fail("probe udp-burst: usage: probe udp-burst <host:port> <count> <size> <max-loss-%>")
	}
	count, _ := strconv.Atoi(args[1])
	size, _ := strconv.Atoi(args[2])
	maxLoss, _ := strconv.ParseFloat(args[3], 64)
	if size < 8 {
		fail("probe udp-burst: size must be >= 8")
	}
	host, portStr, err := net.SplitHostPort(args[0])
	if err != nil {
		fail("probe udp-burst: %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	dst := socks5.Addr{Host: host, Port: port, Domain: net.ParseIP(host) == nil}

	ctrl, relay := udpAssociate()
	defer ctrl.Close()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fail("probe udp-burst: listen: %v", err)
	}
	defer pc.Close()

	payload := func(seq int) []byte {
		p := make([]byte, size)
		binary.BigEndian.PutUint64(p, uint64(seq))
		for i := 8; i < size; i++ {
			p[i] = byte(seq + i)
		}
		return p
	}
	pc.SetReadBuffer(1 << 20) //nolint:errcheck // best effort; capped by net.core.rmem_max
	received := make(map[int]bool, count)
	buf := make([]byte, 65535)
	// Keep at most ~64 KiB in flight (and at most 32 datagrams), the way a
	// real sender paces itself: every hop's socket buffer (about 208 KiB by
	// default) must hold a whole window, or large datagrams are dropped
	// before pshield even sees them.
	window := 64 << 10 / size
	if window < 1 {
		window = 1
	}
	if window > 32 {
		window = 32
	}
	for start := 0; start < count; start += window {
		end := start + window
		if end > count {
			end = count
		}
		for seq := start; seq < end; seq++ {
			if _, err := pc.WriteToUDP(socks5.AppendUDPDatagram(nil, dst, payload(seq)), relay); err != nil {
				fail("probe udp-burst: send %d: %v", seq, err)
			}
		}
		deadline := time.Now().Add(time.Second)
		for pending := end - start; pending > 0; {
			pc.SetReadDeadline(deadline) //nolint:errcheck
			n, _, err := pc.ReadFromUDP(buf)
			if err != nil {
				break // the rest of this window counts as lost
			}
			from, p, err := socks5.ParseUDPDatagram(buf[:n])
			if err != nil || from != dst || len(p) != size {
				fail("probe udp-burst: bad echo from %+v (%d bytes, %v)", from, len(p), err)
			}
			seq := int(binary.BigEndian.Uint64(p))
			if seq < start || seq >= end || received[seq] {
				continue // late or duplicate
			}
			want := payload(seq)
			if string(p) != string(want) {
				fail("probe udp-burst: datagram %d corrupted", seq)
			}
			received[seq] = true
			pending--
		}
	}
	loss := 100 * float64(count-len(received)) / float64(count)
	fmt.Printf("probe udp-burst: sent=%d received=%d size=%d loss=%.2f%%\n", count, len(received), size, loss)
	if loss > maxLoss {
		fail("probe udp-burst: loss %.2f%% exceeds %.2f%%", loss, maxLoss)
	}
}

// udpAssociate opens a SOCKS5 UDP association through $ALL_PROXY and returns
// the control connection (keep it open) and the relay address.
func udpAssociate() (net.Conn, *net.UDPAddr) {
	u, err := url.Parse(os.Getenv("ALL_PROXY"))
	if err != nil || u.Scheme != "socks5h" {
		fail("probe: ALL_PROXY = %q, want socks5h://host:port", os.Getenv("ALL_PROXY"))
	}
	ctrl, err := net.DialTimeout("tcp", u.Host, 5*time.Second)
	if err != nil {
		fail("probe: dial %s: %v", u.Host, err)
	}
	ctrl.SetDeadline(time.Now().Add(5 * time.Second))            //nolint:errcheck
	ctrl.Write([]byte{0x05, 0x01, 0x00})                         //nolint:errcheck
	io.ReadFull(ctrl, make([]byte, 2))                           //nolint:errcheck
	ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) //nolint:errcheck
	reply := make([]byte, 10)
	if _, err := io.ReadFull(ctrl, reply); err != nil || reply[1] != 0x00 || reply[3] != 0x01 {
		fail("probe: UDP ASSOCIATE failed: reply %x, %v", reply, err)
	}
	ctrl.SetDeadline(time.Time{}) //nolint:errcheck
	return ctrl, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(reply[8])<<8 | int(reply[9])}
}

// runDirect: probe direct udp|tcp <ip:port> — a connection that bypasses
// the proxy must fail at once with ENETUNREACH (the sandbox has no route),
// which is what lets QUIC clients fall back to TCP through the proxy quickly.
func runDirect(args []string) {
	if len(args) != 2 {
		fail("probe direct: usage: probe direct udp|tcp <ip:port>")
	}
	start := time.Now()
	c, err := net.DialTimeout(args[0], args[1], 5*time.Second)
	if err == nil {
		_, err = c.Write([]byte("probe"))
		c.Close()
	}
	elapsed := time.Since(start)
	if !errors.Is(err, syscall.ENETUNREACH) {
		fail("probe direct: %s %s: err = %v, want ENETUNREACH", args[0], args[1], err)
	}
	if elapsed > time.Second {
		fail("probe direct: %s %s failed after %s, want immediately", args[0], args[1], elapsed)
	}
	fmt.Printf("probe direct: OK   %s %s -> ENETUNREACH in %s\n", args[0], args[1], elapsed.Round(time.Microsecond))
}

// runTLS: probe tls http|socks <host:port> <ca.pem> — a real TLS handshake
// through the tunnel, verifying the server certificate for host against
// ca.pem and offering h2 and http/1.1. The test's TLS server answers with the
// SNI and ALPN it saw, which the probe prints.
func runTLS(args []string) {
	if len(args) != 3 {
		fail("probe tls: usage: probe tls http|socks <host:port> <ca.pem>")
	}
	host, _, err := net.SplitHostPort(args[1])
	if err != nil {
		fail("probe tls: %v", err)
	}
	pem, err := os.ReadFile(args[2])
	if err != nil {
		fail("probe tls: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		fail("probe tls: no certificate in %s", args[2])
	}
	conn, err := dialVia(args[0], args[1])
	if err != nil {
		fail("probe tls: dial: %v", err)
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	tc.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	if err := tc.Handshake(); err != nil {
		fail("probe tls: handshake: %v", err)
	}
	line, err := bufio.NewReader(tc).ReadString('\n')
	if err != nil {
		fail("probe tls: read: %v", err)
	}
	st := tc.ConnectionState()
	fmt.Printf("probe tls: OK   via=%s client_alpn=%s server_said=%s\n", args[0], st.NegotiatedProtocol, strings.TrimSpace(line))
}
