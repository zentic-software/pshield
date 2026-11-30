// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NetworkExt is the file extension for the per-invocation network policy
// sidecar. The file lives alongside the token file in tokenDir and lists
// the resolved (post-include, post-workspace) network.allow entries so
// pshield-service can apply workspace overrides without re-resolving the
// workspace context — which it cannot, since it does not know which
// workspace (if any) the invocation came from.
const NetworkExt = ".network"

// WriteNetworkPolicy writes the resolved network.allow list to
// tokenDir/<token>.network, one entry per line. An empty list is written
// as a zero-byte file so the proxy can distinguish "intentionally deny
// all" from "sidecar missing" (in which case it falls back to the YAML).
func WriteNetworkPolicy(tokenDir, token string, allow []string) error {
	var b strings.Builder
	for _, a := range allow {
		b.WriteString(a)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(tokenDir, token+NetworkExt), []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write network policy: %w", withoutPath(err))
	}
	return nil
}

// ReadNetworkPolicy reads tokenDir/<token>.network and returns the allow
// list. Returns an error matching fs.ErrNotExist (errors.Is) when the
// sidecar is absent — callers should fall back to the YAML's allow list in
// that case. Errors leave out the path, because its file name is the run's
// token.
func ReadNetworkPolicy(tokenDir, token string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(tokenDir, token+NetworkExt))
	if err != nil {
		return nil, fmt.Errorf("read network policy: %w", withoutPath(err))
	}
	var allow []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			allow = append(allow, line)
		}
	}
	return allow, nil
}

// RemoveNetworkPolicy deletes the network policy sidecar. Safe to call
// when the file is already gone.
func RemoveNetworkPolicy(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token+NetworkExt)) //nolint:errcheck
}

// ProfileExt is the file extension for the sidecar naming the profile file a
// run was started from, for the profile= field of pshield-service's log. The
// tool name cannot say: a profile started by path has no installed file, and
// an installed profile of the same name is a different file.
const ProfileExt = ".profile"

// WriteProfilePath records the run's profile file, as an absolute path.
func WriteProfilePath(tokenDir, token, path string) error {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if err := os.WriteFile(filepath.Join(tokenDir, token+ProfileExt), []byte(path), 0o600); err != nil {
		return fmt.Errorf("write profile path: %w", withoutPath(err))
	}
	return nil
}

// ReadProfilePath returns the run's profile file, or "" if none was recorded.
func ReadProfilePath(tokenDir, token string) string {
	data, err := os.ReadFile(filepath.Join(tokenDir, token+ProfileExt))
	if err != nil {
		return ""
	}
	return string(data)
}

// RemoveProfilePath deletes the profile path sidecar. Safe to call when the
// file is already gone.
func RemoveProfilePath(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token+ProfileExt)) //nolint:errcheck
}
