// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/zentic-software/pshield/internal/policy"
)

// MaxContentBytes bounds one rendered content mount (content plus the host
// file it is combined with).
const MaxContentBytes = 64 << 10

// ContentFile is a rendered content mount: a private host file ro-bound at
// Sandbox (see Options.ContentFiles).
type ContentFile struct {
	Host    string
	Sandbox string
}

// SplitContentMounts removes the content entries from cfg.Filesystem.RO and
// returns them. The launcher does this before any mount check, since a
// content entry is not a host bind: its prepend/append source is checked on
// its own (ContentSourceConfig) and the rendered file is bound via
// Options.ContentFiles.
func SplitContentMounts(cfg *policy.Config) []policy.Mount {
	var content []policy.Mount
	kept := cfg.Filesystem.RO[:0:0]
	for _, m := range cfg.Filesystem.RO {
		if m.IsContent {
			content = append(content, m)
		} else {
			kept = append(kept, m)
		}
	}
	cfg.Filesystem.RO = kept
	return content
}

// ContentSourceConfig returns a config whose ro mounts are the host files
// that prepend/append entries copy into the sandbox. Copying a file exposes
// it just like a ro mount would, so the launcher runs CheckMountDeny and
// CheckMountRuntimeDir on it.
func ContentSourceConfig(entries []policy.Mount) *policy.Config {
	cfg := &policy.Config{}
	for _, m := range entries {
		if m.Mode != policy.ContentReplace {
			cfg.Filesystem.RO = append(cfg.Filesystem.RO, policy.Mount{Host: m.Host, Sandbox: m.Host})
		}
	}
	return cfg
}

// RenderContentMounts renders each content entry into its own read-only file
// under dir (created 0700) and returns the files to bind, plus a note for
// each entry it skipped:
//
//   - the template needs the proxy and the run has none (policy.ErrNoProxy);
//   - the destination does not exist on the host and its directory is
//     mounted from the host (mounted reports that), where bwrap cannot create
//     the mount point inside a read-only bind.
//
// With prepend/append the host file (Mount.Host) is read and combined with
// the rendered text, separated by a newline; a missing host file counts as
// empty. The host file itself is never written.
func RenderContentMounts(entries []policy.Mount, dir string, p policy.ContentParams, mounted func(string) bool) ([]ContentFile, []string, error) {
	var files []ContentFile
	var notes []string
	for i, m := range entries {
		dest := expandMountPath(m.Sandbox)
		if !filepath.IsAbs(dest) {
			return nil, nil, fmt.Errorf("content mount %q: sandbox path must be absolute", m.Sandbox)
		}
		text, err := policy.RenderContent(m.Content, p)
		if errors.Is(err, policy.ErrNoProxy) {
			notes = append(notes, fmt.Sprintf("content mount %s skipped: it uses the pshield proxy, which this run does not have", dest))
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("content mount %s: %w", dest, err)
		}

		var host []byte
		if m.Mode != policy.ContentReplace {
			host, err = os.ReadFile(expandMountPath(m.Host))
			if err != nil && !os.IsNotExist(err) {
				return nil, nil, fmt.Errorf("content mount %s: read %s: %w", dest, m.Host, err)
			}
		}
		var out []byte
		switch m.Mode {
		case policy.ContentPrepend:
			out = append(withNewline([]byte(text)), host...)
		case policy.ContentAppend:
			out = append(withNewline(host), text...)
		default:
			out = []byte(text)
		}
		if len(out) > MaxContentBytes {
			return nil, nil, fmt.Errorf("content mount %s: %d bytes exceeds the %d-byte limit", dest, len(out), MaxContentBytes)
		}

		if _, err := os.Lstat(dest); os.IsNotExist(err) && mounted(filepath.Dir(dest)) {
			notes = append(notes, fmt.Sprintf("content mount %s skipped: it does not exist on the host and its directory is mounted from the host, where the mount point cannot be created", dest))
			continue
		}

		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("content mount dir: %w", err)
		}
		f := filepath.Join(dir, strconv.Itoa(i))
		if err := os.WriteFile(f, out, 0o444); err != nil {
			return nil, nil, fmt.Errorf("content mount %s: %w", dest, err)
		}
		files = append(files, ContentFile{Host: f, Sandbox: dest})
	}
	return files, notes, nil
}

// withNewline returns b, ending in a newline unless it is empty.
func withNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return append(b, '\n')
	}
	return b
}
