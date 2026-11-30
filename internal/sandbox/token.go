// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// NewToken generates a cryptographically random hex token suitable for use as
// a one-time invocation identifier.
func NewToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// RunID returns the run's public name, derived one way from its token: the
// token is a secret (it carries the tool's network access), while the run ID
// names everything that may be seen. Every per-run path mounted into the
// sandbox is named by it, not by the token, because a mount's source path
// shows in /proc/<pid>/mountinfo, which any process that can see the PID may
// read without a ptrace check (a share: [pid] sandbox sees them all).
func RunID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// LogRunID is the run ID as logs and the banner show it (run=): its first 8
// characters, which prefix the run's directory names, so one grep finds both.
func LogRunID(token string) string {
	return RunID(token)[:8]
}

// WriteToken writes toolName to tokenDir/token so pshield-service can validate it.
func WriteToken(tokenDir, token, toolName string) error {
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token dir: %w", err)
	}
	path := filepath.Join(tokenDir, token)
	if err := os.WriteFile(path, []byte(toolName), 0o600); err != nil {
		return fmt.Errorf("write token: %w", withoutPath(err))
	}
	return nil
}

// RemoveToken deletes the token file. Safe to call even if the file is gone.
func RemoveToken(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token)) //nolint:errcheck
}

// withoutPath returns err with the paths of an *fs.PathError or *os.LinkError
// left out, keeping only the cause. Every file in tokenDir is named by its
// run's token, a secret, so an error about one must not carry its path into
// a log or onto the terminal.
func withoutPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return err
}
