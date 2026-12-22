// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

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
// empty, or skips the entry without a note under if_exists. The host file
// itself is never written. One inside a writable mount of the run (writable
// gives its outermost root) is read by readContentSource, never through a
// symlink.
func RenderContentMounts(entries []policy.Mount, dir string, p policy.ContentParams, mounted func(string) bool, writable func(string) (string, bool)) ([]ContentFile, []string, error) {
	var files []ContentFile
	var notes []string
	for i, m := range entries {
		dest := expandMountPath(m.Sandbox)
		if !filepath.IsAbs(dest) {
			return nil, nil, fmt.Errorf("content mount %q: sandbox path must be absolute", m.Sandbox)
		}
		// The host file first: under if_exists a missing one skips the entry
		// before anything could add a note.
		var host []byte
		if m.Mode != policy.ContentReplace {
			var err error
			host, err = readContentSource(expandMountPath(m.Host), writable)
			if errors.Is(err, os.ErrNotExist) {
				if m.IfExists {
					continue
				}
				host, err = nil, nil
			}
			if err != nil {
				return nil, nil, fmt.Errorf("content mount %s: %w", dest, err)
			}
		}
		text, err := policy.RenderContent(m.Content, p)
		if errors.Is(err, policy.ErrNoProxy) {
			notes = append(notes, fmt.Sprintf("content mount %s skipped: it uses the pshield proxy, which this run does not have", dest))
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("content mount %s: %w", dest, err)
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

// readContentSource reads the host file a prepend/append entry combines.
// Outside every writable mount it is read like any host file. Inside one, a
// sandbox may have replaced it, or a directory on the way, with a symlink to a
// file it cannot see (~/.codex/.env -> ~/.ssh/id_ed25519), or with a FIFO that
// would hang the launcher. So it is opened from the outermost writable root
// without following symlinks (OpenProjectPath) and must be a regular file. A
// missing file returns an error wrapping os.ErrNotExist.
func readContentSource(src string, writable func(string) (string, bool)) ([]byte, error) {
	root, ok := writable(src)
	if !ok {
		b, err := os.ReadFile(src)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", src, err)
		}
		return b, err
	}
	// A source that is itself a writable mount (a file: true entry) is opened
	// from its parent, which no sandbox can write.
	base, rel := root, strings.TrimPrefix(strings.TrimPrefix(src, root), "/")
	if src == root {
		base, rel = filepath.Dir(src), filepath.Base(src)
	}
	f, err := OpenProjectPath(base, rel, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%s is in a directory the sandbox can write, so it is never read through a symlink (remove the link): %w", src, err)
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return nil, fmt.Errorf("stat %s: %w", src, err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%s is not a regular file", src)
	}
	// Reopen the O_PATH descriptor for reading: /proc/self/fd names the inode
	// already checked, so nothing is resolved again.
	r, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", src, err)
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, MaxContentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", src, err)
	}
	return b, nil
}

// WritableRoot returns the outermost writable mount of the run (rw,
// dev_bind, or rw_append) whose host source holds path, as written or with
// symlinks resolved. Outermost, because a mount inside another one is itself
// a path the sandbox could have replaced.
func WritableRoot(cfg *policy.Config, opts Options, path string) (string, bool) {
	var roots []string
	for _, list := range [][]policy.Mount{cfg.Filesystem.RW, cfg.Filesystem.DevBind} {
		for _, m := range list {
			if m.ProjectBase != "" {
				roots = append(roots, filepath.Join(m.ProjectBase, m.ProjectRel))
			}
			pairs, err := expandMountPairs(m)
			if err != nil {
				continue
			}
			for _, pr := range pairs {
				roots = append(roots, pr[0], mountSource(pr[0]))
			}
		}
	}
	for _, raw := range opts.RWAppend {
		paths, err := expandAppendPath(raw)
		if err != nil {
			continue
		}
		for _, p := range paths {
			roots = append(roots, p, mountSource(p))
		}
	}
	best := ""
	for _, r := range roots {
		if r == "" || !filepath.IsAbs(r) {
			continue
		}
		inside := path == r || strings.HasPrefix(path, strings.TrimSuffix(r, "/")+"/")
		if inside && (best == "" || len(r) < len(best)) {
			best = r
		}
	}
	return best, best != ""
}

// withNewline returns b, ending in a newline unless it is empty.
func withNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		return append(b, '\n')
	}
	return b
}
