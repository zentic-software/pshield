// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package dbus launches and manages xdg-dbus-proxy instances for D-Bus filtering.
//
// When a tool policy includes a dbus: section, pshield starts one or two
// xdg-dbus-proxy processes (session bus, system bus, or both). Each proxy
// creates a filtered socket in a temp directory; the sandbox bind-mounts the
// filtered socket in place of the real bus socket, giving the sandboxed app
// mediated access to only the D-Bus interfaces listed in the policy.
package dbus

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

// LogFunc is called once per D-Bus message the proxy logs (--log), and for
// each line of the proxy's own diagnostics. bus is "session" or "system",
// verdict one of the Verdict* constants, and msg the message's header line
// from xdg-dbus-proxy (plus any notes, joined by " | ").
type LogFunc func(bus, verdict, msg string)

// Proxy holds the state of running xdg-dbus-proxy processes.
type Proxy struct {
	// FilteredSessionSocket is the path to the filtered session bus socket
	// that should be bind-mounted into the sandbox. Empty if no session
	// bus filtering was requested.
	FilteredSessionSocket string
	// FilteredSystemSocket is the path to the filtered system bus socket.
	// Empty if no system bus filtering was requested.
	FilteredSystemSocket string

	tmpDir string
	cmds   []*exec.Cmd
	wg     sync.WaitGroup // tracks log reader goroutines
}

// Start launches xdg-dbus-proxy processes based on the DBusConfig.
// The runtimeDir is used to locate the real session bus socket.
// When logFn is non-nil, --log is passed to xdg-dbus-proxy and every message
// it logs reaches logFn with its verdict (see forwardLog).
// Returns a Proxy whose filtered sockets should be bind-mounted into the sandbox.
func Start(cfg *policy.DBusConfig, runtimeDir string, logFn LogFunc) (*Proxy, error) {
	proxyPath, err := exec.LookPath("xdg-dbus-proxy")
	if err != nil {
		return nil, fmt.Errorf("dbus: xdg-dbus-proxy not found in PATH; install xdg-dbus-proxy for D-Bus filtering")
	}

	tmpDir, err := os.MkdirTemp("", "pshield-dbus-*")
	if err != nil {
		return nil, fmt.Errorf("dbus: create temp dir: %w", err)
	}

	p := &Proxy{tmpDir: tmpDir}

	if cfg.Session != nil {
		sock := filepath.Join(tmpDir, "session-bus")
		args := buildProxyArgs(sessionBusAddr(runtimeDir), sock, cfg.Session)
		if err := p.start(proxyPath, args, "session", "session", sock, logFn); err != nil {
			p.Stop()
			return nil, err
		}
		p.FilteredSessionSocket = sock
	}

	if cfg.System != nil {
		sock := filepath.Join(tmpDir, "system-bus")
		args := buildProxyArgs(systemBusAddr, sock, cfg.System)
		if err := p.start(proxyPath, args, "system", "system", sock, logFn); err != nil {
			p.Stop()
			return nil, err
		}
		p.FilteredSystemSocket = sock
	}

	return p, nil
}

// start launches one xdg-dbus-proxy and waits for its socket. label names the
// proxy in errors ("session", "system log-only").
func (p *Proxy) start(proxyPath string, args []string, bus, label, sock string, logFn LogFunc) error {
	if logFn != nil {
		args = append(args, "--log")
	}
	cmd := exec.Command(proxyPath, args...)
	// Die with pshield, even a SIGKILLed one: an orphaned proxy would keep
	// the sandbox's filtered bus open after pshield-service has revoked the
	// run. Pdeathsig fires when the creating thread exits; pshield never
	// locks a goroutine to a thread, so Go only ends threads with the process.
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var err error
	if logFn != nil {
		err = p.startLogged(cmd, bus, logFn)
	} else {
		cmd.Stderr = os.Stderr
		err = cmd.Start()
	}
	if err != nil {
		return fmt.Errorf("dbus: start %s proxy: %w", label, err)
	}
	p.cmds = append(p.cmds, cmd)
	if err := waitForSocket(sock); err != nil {
		return fmt.Errorf("dbus: %s proxy socket not ready: %w", label, err)
	}
	return nil
}

// startLogged starts cmd with its --log output (stdout, where xdg-dbus-proxy
// prints it) assembled into one logFn call per message, and its own
// diagnostics (stderr) passed to logFn and, as without logging, the terminal.
// The traffic log goes to the journal only. The pipes are pshield's own rather
// than exec's StdoutPipe/StderrPipe, which Wait closes: this way the readers
// drain everything the proxy wrote even after Stop has killed it.
func (p *Proxy) startLogged(cmd *exec.Cmd, bus string, logFn LogFunc) error {
	outR, outW, err := os.Pipe()
	if err != nil {
		return err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return err
	}
	cmd.Stdout, cmd.Stderr = outW, errW
	err = cmd.Start()
	// The child has its own copies; ours would keep the readers from seeing EOF.
	outW.Close()
	errW.Close()
	if err != nil {
		outR.Close()
		errR.Close()
		return err
	}
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		defer outR.Close()
		forwardLog(outR, bus, logFn, logIdle)
	}()
	go func() {
		defer p.wg.Done()
		defer errR.Close()
		sc := bufio.NewScanner(errR)
		for sc.Scan() {
			fmt.Fprintln(os.Stderr, sc.Text())
			logFn(bus, VerdictNote, sc.Text())
		}
	}()
	return nil
}

// PIDs lists the running xdg-dbus-proxy processes.
func (p *Proxy) PIDs() []int {
	var out []int
	for _, cmd := range p.cmds {
		if cmd.Process != nil {
			out = append(out, cmd.Process.Pid)
		}
	}
	return out
}

// Stop terminates all running xdg-dbus-proxy processes, waits for log reader
// goroutines to finish, and cleans up temp files.
func (p *Proxy) Stop() {
	for _, cmd := range p.cmds {
		if cmd.Process != nil {
			cmd.Process.Kill() //nolint:errcheck
			cmd.Wait()         //nolint:errcheck
		}
	}
	p.wg.Wait()
	if p.tmpDir != "" {
		os.RemoveAll(p.tmpDir) //nolint:errcheck
	}
}

// StartLogOnly launches xdg-dbus-proxy in passthrough mode (no --filter) with
// logging enabled. This provides visibility into D-Bus usage for tools that
// mount the bus socket directly without a dbus: section in their policy.
// When logFn is non-nil, --log is passed so all D-Bus traffic is logged.
// sessionBus/systemBus control which buses are proxied.
func StartLogOnly(runtimeDir string, sessionBus, systemBus bool, logFn LogFunc) (*Proxy, error) {
	proxyPath, err := exec.LookPath("xdg-dbus-proxy")
	if err != nil {
		return nil, fmt.Errorf("dbus: xdg-dbus-proxy not found in PATH; install xdg-dbus-proxy for D-Bus logging")
	}

	tmpDir, err := os.MkdirTemp("", "pshield-dbus-*")
	if err != nil {
		return nil, fmt.Errorf("dbus: create temp dir: %w", err)
	}

	p := &Proxy{tmpDir: tmpDir}

	if sessionBus {
		sock := filepath.Join(tmpDir, "session-bus")
		args := buildLogOnlyArgs(sessionBusAddr(runtimeDir), sock)
		if err := p.start(proxyPath, args, "session", "session log-only", sock, logFn); err != nil {
			p.Stop()
			return nil, err
		}
		p.FilteredSessionSocket = sock
	}

	if systemBus {
		sock := filepath.Join(tmpDir, "system-bus")
		args := buildLogOnlyArgs(systemBusAddr, sock)
		if err := p.start(proxyPath, args, "system", "system log-only", sock, logFn); err != nil {
			p.Stop()
			return nil, err
		}
		p.FilteredSystemSocket = sock
	}

	return p, nil
}

// buildProxyArgs constructs the xdg-dbus-proxy argument list for a single bus.
func buildProxyArgs(busAddr, filteredSock string, bus *policy.DBusBusConfig) []string {
	args := []string{busAddr, filteredSock, "--filter"}
	for _, iface := range bus.Talk {
		args = append(args, "--talk="+iface)
	}
	for _, iface := range bus.See {
		args = append(args, "--see="+iface)
	}
	for _, method := range bus.Call {
		args = append(args, "--call="+method)
	}
	return args
}

// buildLogOnlyArgs constructs args for passthrough mode — no --filter means
// everything is allowed, but --log (added by caller) still records traffic.
func buildLogOnlyArgs(busAddr, filteredSock string) []string {
	return []string{busAddr, filteredSock}
}

const systemBusAddr = "unix:path=/var/run/dbus/system_bus_socket"

// sessionBusAddr returns the D-Bus address for the session bus.
// It uses DBUS_SESSION_BUS_ADDRESS if set, otherwise falls back to
// unix:path=$XDG_RUNTIME_DIR/bus. xdg-dbus-proxy requires a D-Bus address
// (e.g. "unix:path=/run/user/1000/bus"), not a raw filesystem path.
func sessionBusAddr(runtimeDir string) string {
	if addr := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); addr != "" {
		// DBUS_SESSION_BUS_ADDRESS may contain multiple addresses separated
		// by ";". Use only the first one — xdg-dbus-proxy accepts a single
		// address.
		if idx := strings.IndexByte(addr, ';'); idx >= 0 {
			addr = addr[:idx]
		}
		return addr
	}
	return "unix:path=" + filepath.Join(runtimeDir, "bus")
}

// waitForSocket polls for the socket file to appear, up to 2 seconds.
// xdg-dbus-proxy creates the socket asynchronously after start; bwrap needs
// it to exist before it can bind-mount it into the sandbox.
func waitForSocket(path string) error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s", path)
}
