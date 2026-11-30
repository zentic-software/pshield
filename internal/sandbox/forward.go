// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Forwarding registration file extensions, written by pshield into tokenDir
// so pshield-service can discover which forwarding direction is active for
// a given run, which ports it covers, and which unix socket to talk to.
const (
	// SandboxToHostExt marks a forward_sandbox_to_host registration: the
	// sandboxed tool listens on these ports inside the sandbox; the host
	// should expose them on its own 127.0.0.1.
	SandboxToHostExt = ".sandbox_to_host"
	// HostToSandboxExt marks a forward_host_to_sandbox registration: the
	// host already has a service listening on these ports; pshield-bridge
	// listens on the matching ports inside the sandbox and forwards to it.
	HostToSandboxExt = ".host_to_sandbox"
)

// WriteSandboxToHost registers the ports listed in forward_sandbox_to_host.
// The file tells pshield-service to bind these ports on the host's 127.0.0.1
// and relay each accepted connection through the unix socket at sockPath
// (which pshield-bridge listens on inside the sandbox).
//
// File format: line 1 is the unix socket path; subsequent lines are port
// numbers, one per line.
func WriteSandboxToHost(tokenDir, token, sockPath string, ports []int) error {
	return writeForwardRegistration(tokenDir, token+SandboxToHostExt, sockPath, ports)
}

// RemoveSandboxToHost deletes the forward_sandbox_to_host registration file.
// Safe to call when the file is already gone.
func RemoveSandboxToHost(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token+SandboxToHostExt)) //nolint:errcheck
}

// WriteHostToSandbox registers the ports listed in forward_host_to_sandbox.
// The file tells pshield-service to listen on the unix socket at sockPath
// and, for each connection from pshield-bridge, dial 127.0.0.1:<port> on
// the host — but only if <port> is in the registered list.
//
// File format: same as WriteSandboxToHost (sockPath, then ports).
func WriteHostToSandbox(tokenDir, token, sockPath string, ports []int) error {
	return writeForwardRegistration(tokenDir, token+HostToSandboxExt, sockPath, ports)
}

// RemoveHostToSandbox deletes the forward_host_to_sandbox registration file.
// Safe to call when the file is already gone.
func RemoveHostToSandbox(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token+HostToSandboxExt)) //nolint:errcheck
}

// ReadForwardRegistration parses a registration file and returns its unix
// socket path and port list. Used for both forward_sandbox_to_host and
// forward_host_to_sandbox files — the on-disk format is identical. Errors
// leave out the path, because its file name is the run's token.
func ReadForwardRegistration(path string) (sockPath string, ports []int, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("read forward registration: %w", withoutPath(err))
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return "", nil, errors.New("forward registration: expected at least 2 lines")
	}
	sockPath = lines[0]
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := strconv.Atoi(line)
		if err != nil {
			return "", nil, fmt.Errorf("forward registration: invalid port %q: %w", line, err)
		}
		ports = append(ports, p)
	}
	return sockPath, ports, nil
}

// SandboxToHostRun is one run's forward_sandbox_to_host registration.
type SandboxToHostRun struct {
	Token    string
	SockPath string
	Ports    []int
	// Registered is the registration file's mtime. Runs that list the same
	// port get it in this order: pshield-service binds for the oldest run
	// first, and the launcher warns when an older run lists one of its ports.
	Registered time.Time
	// Err is set when the file could not be read or parsed (SockPath and
	// Ports are then empty). The run is still listed: a read can fail
	// transiently (EMFILE), and a reader that dropped the run would treat
	// it as ended and close its listeners.
	Err error
}

// ListSandboxToHost returns the forward_sandbox_to_host registrations in
// tokenDir, oldest first (ties broken by token, so every reader agrees on
// the order). A file removed since the directory was listed is left out.
func ListSandboxToHost(tokenDir string) ([]SandboxToHostRun, error) {
	entries, err := os.ReadDir(tokenDir)
	if err != nil {
		return nil, err
	}
	var runs []SandboxToHostRun
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, SandboxToHostExt) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		r := SandboxToHostRun{Token: strings.TrimSuffix(name, SandboxToHostExt), Registered: info.ModTime()}
		r.SockPath, r.Ports, r.Err = ReadForwardRegistration(filepath.Join(tokenDir, name))
		if errors.Is(r.Err, fs.ErrNotExist) {
			continue
		}
		runs = append(runs, r)
	}
	sort.Slice(runs, func(i, j int) bool {
		if !runs[i].Registered.Equal(runs[j].Registered) {
			return runs[i].Registered.Before(runs[j].Registered)
		}
		return runs[i].Token < runs[j].Token
	})
	return runs, nil
}

// writeForwardRegistration writes the file under a dot-prefixed temporary
// name and renames it into place, so pshield-service and other launchers
// never read a half-written file (Reap skips dot files, as for the lease).
func writeForwardRegistration(tokenDir, fileName, sockPath string, ports []int) error {
	var b strings.Builder
	b.WriteString(sockPath)
	b.WriteByte('\n')
	for _, p := range ports {
		fmt.Fprintf(&b, "%d\n", p)
	}
	tmp := filepath.Join(tokenDir, ".tmp-"+fileName)
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write forward registration: %w", withoutPath(err))
	}
	if err := os.Rename(tmp, filepath.Join(tokenDir, fileName)); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("write forward registration: %w", withoutPath(err))
	}
	return nil
}
