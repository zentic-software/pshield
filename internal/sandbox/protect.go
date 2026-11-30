// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// protectMount returns the bwrap args that keep every opts.Protected
// directory read-only and in place below a mount that BuildBwrapArgs has just
// emitted, for every writable one (rw, rw_append, dev_bind: host src shown at
// sandbox dst). Called right after each such mount, so the pins land after the
// mount they sit in and before any later mount nested under them.
//
// A protected directory is the trust anchor of a later, possibly unsandboxed,
// decision: a registered workspace's <root>/.pshield (whose config.yaml
// governs every run in that workspace) or the exe_var shim dir. ro-binding
// the directory alone is not enough when the sandbox can write one of its
// ancestors: the tool could rename an ancestor aside (the ro mount moves with
// it) and recreate the path with a config of its own, which the host would
// then honor on the next run there. rename(2) and rmdir(2) fail with EBUSY
// only on a mount point itself, so every directory strictly between the mount
// and the protected directory is pinned by binding it onto itself with the
// mount's own flag (same host directory, same access), and the protected
// directory is then ro-bound at its in-sandbox location (dst-relative, so a
// remap is covered too). bwrap marks all of these MNT_LOCKED, so the tool
// cannot unmount them either.
//
// A protected directory that is missing but reachable is created first: a
// tool could otherwise create it itself and plant a config. A workspace's
// root is never created, though: a missing one is a stale registration (the
// project was moved or deleted), and recreating it would litter the host with
// an empty folder. The tool could create it just as well, and the next run
// there would trust whatever config it planted, so the run is refused with a
// *StaleWorkspaceError instead. A writable mount whose source lies inside a
// protected directory would expose it writable under another name, so it is
// an error.
func protectMount(flag, src, dst string, protected []Protected) ([]string, error) {
	if len(protected) == 0 {
		return nil, nil
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		return nil, fmt.Errorf("resolve mount path %q: %w", src, err)
	}
	real := ResolveSymlinks(abs)
	var args []string
	for _, pr := range protected {
		p := pr.Dir
		if pathWithin(real, p) && real != p {
			return nil, fmt.Errorf("writable mount %q exposes protected directory %q, which must stay read-only in the sandbox", src, p)
		}
		if !pathWithin(p, real) {
			continue
		}
		if pr.Workspace {
			root := filepath.Dir(p)
			if Missing(root) {
				return nil, &StaleWorkspaceError{Root: root}
			}
			if err := os.Mkdir(p, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return nil, fmt.Errorf("create protected directory %q: %w", p, err)
			}
		} else if err := os.MkdirAll(p, 0o755); err != nil {
			return nil, fmt.Errorf("create protected directory %q: %w", p, err)
		}
		rel, err := filepath.Rel(real, p)
		if err != nil {
			return nil, fmt.Errorf("protect %q under %q: %w", p, src, err)
		}
		if rel != "." {
			parts := strings.Split(rel, string(filepath.Separator))
			for i := 1; i < len(parts); i++ {
				sub := filepath.Join(parts[:i]...)
				args = append(args, flag, filepath.Join(real, sub), filepath.Join(dst, sub))
			}
		}
		args = append(args, "--ro-bind", p, filepath.Join(dst, rel))
	}
	return args, nil
}

// Protected is a host directory that must stay read-only and in place
// wherever a writable mount exposes it (see protectMount).
type Protected struct {
	// Dir is the real path, see ProtectedDir.
	Dir string
	// Workspace marks Dir as a registered workspace's <root>/.pshield, whose
	// root must already exist.
	Workspace bool
}

// StaleWorkspaceError reports a registered workspace root that no longer
// exists but that a writable mount of the run covers, so the tool could
// create it and plant a config the next run there would trust.
type StaleWorkspaceError struct {
	Root string
}

func (e *StaleWorkspaceError) Error() string {
	return fmt.Sprintf("registered workspace %s no longer exists, and this run could create it", e.Root)
}

// Missing reports whether p does not exist, following symlinks, so a
// dangling symlink counts as missing.
func Missing(p string) bool {
	_, err := os.Stat(p)
	return errors.Is(err, fs.ErrNotExist)
}

// ProtectedDir returns the host path to protect for a directory: absolute,
// cleaned, and symlink-resolved (through the deepest existing ancestor when it
// does not exist yet), since protectMount compares real paths.
func ProtectedDir(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	return ResolveSymlinks(abs)
}

// pathWithin reports whether p equals dir or lies beneath it.
func pathWithin(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+string(filepath.Separator))
}
