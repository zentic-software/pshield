// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// maxSymlinkHops bounds symlink resolution in WriteFileAtomic, like the
// kernel's ELOOP limit.
const maxSymlinkHops = 40

// WriteFileAtomic replaces the file at p with data so that a reader sees either
// the old content or the new, never an empty or partial file: a launch that
// reads config.yaml mid-write must not find it without pwd.deny or
// workspaces:. It writes a temp file in the same directory, fsyncs it, gives it
// the original file's mode and owner, renames it over the target, and fsyncs
// the directory. A new file gets perm. If p is a symlink, the file it resolves
// to is replaced and the link is kept, as os.WriteFile does.
func WriteFileAtomic(p string, data []byte, perm os.FileMode) error {
	target, err := resolveSymlinks(p)
	if err != nil {
		return err
	}
	mode := perm.Perm()
	uid, gid := -1, -1
	if fi, err := os.Stat(target); err == nil {
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(target)
	f, err := os.CreateTemp(dir, "."+filepath.Base(target)+".*.tmp")
	if err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", p, err)
	}
	if uid >= 0 {
		if err := chownIfDifferent(f, uid, gid); err != nil {
			_ = f.Close()
			return fmt.Errorf("write %s: %w", p, err)
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("write %s: %w", p, err)
	}
	renamed = true
	if d, err := os.Open(dir); err == nil {
		// The rename is done: a failed directory fsync only weakens crash
		// durability, so it is not reported.
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// chownIfDifferent gives f the owner uid:gid when it has another one. Without
// the right to (a user editing their own copy of a root-owned file), the temp
// file keeps the caller's owner.
func chownIfDifferent(f *os.File, uid, gid int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) == uid && int(st.Gid) == gid {
		return nil
	}
	if err := f.Chown(uid, gid); err != nil && !errors.Is(err, fs.ErrPermission) {
		return err
	}
	return nil
}

// resolveSymlinks follows p through any chain of symlinks, also to a target
// that does not exist yet, and returns the path of the file it names.
func resolveSymlinks(p string) (string, error) {
	for i := 0; i < maxSymlinkHops; i++ {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return p, nil
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			return p, nil
		}
		link, err := os.Readlink(p)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(link) {
			link = filepath.Join(filepath.Dir(p), link)
		}
		p = link
	}
	return "", fmt.Errorf("write %s: %w", p, syscall.ELOOP)
}
