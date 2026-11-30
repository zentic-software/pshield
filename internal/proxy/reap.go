// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zentic-software/pshield/internal/sandbox"
)

// DetailLauncherGone is the REVOKED detail for a run whose pshield launcher
// died without cleaning up (SIGKILL, OOM kill, a crash).
const DetailLauncherGone = "launcher_gone"

// runDirs are the per-run directories next to the token dir
// ($XDG_RUNTIME_DIR/pshield/<name>/<run ID>): rendered content mounts and the
// synthetic passwd/group, and the two port-forward socket dirs.
var runDirs = []string{"files", "sandbox_to_host", "host_to_sandbox"}

// track registers an open tunnel or UDP association of a run, so revoking the
// run closes it. The returned func unregisters it.
func (h *Handler) track(token string, c io.Closer) func() {
	h.runsMu.Lock()
	defer h.runsMu.Unlock()
	if h.runs == nil {
		h.runs = map[string]map[io.Closer]struct{}{}
	}
	if h.runs[token] == nil {
		h.runs[token] = map[io.Closer]struct{}{}
	}
	h.runs[token][c] = struct{}{}
	return func() {
		h.runsMu.Lock()
		defer h.runsMu.Unlock()
		delete(h.runs[token], c)
		if len(h.runs[token]) == 0 {
			delete(h.runs, token)
		}
	}
}

// closeRun closes every open tunnel and UDP association of a run.
func (h *Handler) closeRun(token string) int {
	h.runsMu.Lock()
	open := h.runs[token]
	delete(h.runs, token)
	h.runsMu.Unlock()
	for c := range open {
		c.Close() //nolint:errcheck
	}
	return len(open)
}

// Reap revokes every run whose launcher is gone. pshield removes a run's
// files itself on any normal exit, Ctrl-C included, but a SIGKILLed pshield
// runs no cleanup: its token would stay valid and its sandbox keep running
// with network access and port forwards. Each run has a lease
// (sandbox.Lease) naming its launcher and sandbox init; when the launcher is
// gone, Reap kills the sandbox's processes, closes the run's tunnels and UDP
// associations, removes its files (the port-forward managers then stop its
// listeners), and logs REVOKED. Files of a run without a lease (left over
// from a crash during cleanup) are removed.
// pshield-service calls Reap at startup and then every 500 ms.
func (h *Handler) Reap() {
	entries, err := os.ReadDir(h.TokenDir)
	if err != nil {
		return
	}
	runs := map[string][]string{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || strings.HasPrefix(name, ".") { // ".tmp-..." while a lease is written
			continue
		}
		token, _, _ := strings.Cut(name, ".")
		runs[token] = append(runs[token], name)
	}
	for token, files := range runs {
		lease, err := sandbox.ReadLease(h.TokenDir, token)
		if err == nil && lease.Launcher.Alive() {
			continue
		}
		h.revoke(token, lease, err == nil, files)
	}
}

func (h *Handler) revoke(token string, lease sandbox.Lease, leased bool, files []string) {
	tool := "-"
	hadToken := false
	if data, err := os.ReadFile(filepath.Join(h.TokenDir, token)); err == nil {
		hadToken = true
		if t := strings.TrimSpace(string(data)); t != "" {
			tool = t
		}
	}
	killed := 0
	if leased {
		killed = lease.Kill()
	}
	closed := h.closeRun(token)
	for _, f := range files {
		if !strings.HasSuffix(f, sandbox.LeaseExt) {
			os.Remove(filepath.Join(h.TokenDir, f)) //nolint:errcheck
		}
	}
	for _, d := range runDirs {
		os.RemoveAll(filepath.Join(filepath.Dir(h.TokenDir), d, sandbox.RunID(token))) //nolint:errcheck
	}
	sandbox.RemoveLease(h.TokenDir, token) // last, as the launcher does
	if leased || hadToken {
		h.logDecision("REVOKED", tool, token, "-", DetailLauncherGone, "",
			fmt.Sprintf("killed=%d", killed), fmt.Sprintf("closed=%d", closed))
	}
}
