// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zentic-software/pshield/internal/policy"
)

// oPath is O_PATH, which package syscall does not define: the same value on
// every Linux architecture pshield builds for.
const oPath = 0x200000

// OpenProjectPath opens base/rel for a bind mount without following a symlink
// anywhere below base: each component is opened with O_NOFOLLOW from the one
// before. base is the project root or working directory, which the launcher
// trusts; everything below it a sandbox may have written, so a link planted
// there (".pshield-local -> ~/.local/bin") is refused instead of choosing
// what gets mounted. With create, missing directories are made the same way.
// The result is an O_PATH descriptor for bwrap's --bind-fd/--ro-bind-fd, so
// nothing can swap the path between this check and the mount. A missing path
// without create returns an error wrapping os.ErrNotExist.
func OpenProjectPath(base, rel string, create bool) (*os.File, error) {
	fd, err := syscall.Open(base, oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", base, err)
	}
	cur := base
	if rel != "" {
		parts := strings.Split(rel, "/")
		for i, part := range parts {
			next := filepath.Join(cur, part)
			flags := oPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
			if i < len(parts)-1 {
				flags |= syscall.O_DIRECTORY
			}
			nfd, err := syscall.Openat(fd, part, flags, 0)
			if errors.Is(err, syscall.ENOENT) && create {
				if merr := syscall.Mkdirat(fd, part, 0o755); merr != nil && !errors.Is(merr, syscall.EEXIST) {
					syscall.Close(fd)
					return nil, fmt.Errorf("mkdir %q: %w", next, merr)
				}
				nfd, err = syscall.Openat(fd, part, flags|syscall.O_DIRECTORY, 0)
			}
			syscall.Close(fd)
			switch {
			case errors.Is(err, syscall.ENOENT):
				return nil, fmt.Errorf("open %q: %w", next, os.ErrNotExist)
			case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
				return nil, fmt.Errorf("%q is a symlink or not a directory: a project path is only mounted through real directories below %q", next, base)
			case err != nil:
				return nil, fmt.Errorf("open %q: %w", next, err)
			}
			fd, cur = nfd, next
		}
	}
	// O_PATH|O_NOFOLLOW opens a symlink in the last component as itself.
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("stat %q: %w", cur, err)
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		syscall.Close(fd)
		return nil, fmt.Errorf("%q is a symlink: a project path is only mounted through real directories below %q", cur, base)
	}
	return os.NewFile(uintptr(fd), cur), nil
}

// DropCoveredProjectMounts removes each rw project mount (ProjectBase set)
// that lies inside another same-path rw mount, such as .pshield-local inside
// the working directory when the tool starts at the project root. It is
// already writable there, and without a bind of its own nothing on the host
// ever resolves the path: a symlink a sandbox put there resolves inside the
// next sandbox, where it cannot reach a host directory. The tools that write
// there create it themselves.
func DropCoveredProjectMounts(cfg *policy.Config) {
	var covers []string
	for _, m := range cfg.Filesystem.RW {
		if m.ProjectBase != "" || m.IsRemap() {
			continue
		}
		pairs, err := expandMountPairs(m)
		if err != nil {
			continue
		}
		for _, pr := range pairs {
			covers = append(covers, mountSource(pr[0]))
		}
	}
	kept := cfg.Filesystem.RW[:0]
	for _, m := range cfg.Filesystem.RW {
		if m.ProjectBase != "" {
			p := filepath.Join(ResolveSymlinks(m.ProjectBase), m.ProjectRel)
			if isUnderSystemMount(p, covers) {
				continue
			}
		}
		kept = append(kept, m)
	}
	cfg.Filesystem.RW = kept
}

// OpenProjectMounts opens every remaining project mount of cfg with
// OpenProjectPath (rw ones created if missing) and returns the descriptors in
// the order of a set function that records each one's bwrap fd: the launcher
// assigns the numbers when it lays out bwrap's extra files. A missing ro
// project path is dropped, as a missing ro path is skipped.
func OpenProjectMounts(cfg *policy.Config) ([]*os.File, []func(fd int), error) {
	var files []*os.File
	var set []func(int)
	fail := func(err error) ([]*os.File, []func(int), error) {
		for _, f := range files {
			f.Close()
		}
		return nil, nil, err
	}
	for _, l := range []struct {
		list *[]policy.Mount
		rw   bool
	}{{&cfg.Filesystem.RW, true}, {&cfg.Filesystem.RO, false}} {
		kept := (*l.list)[:0]
		for _, m := range *l.list {
			if m.ProjectBase != "" {
				f, err := OpenProjectPath(m.ProjectBase, m.ProjectRel, l.rw)
				if !l.rw && errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return fail(err)
				}
				files = append(files, f)
			}
			kept = append(kept, m)
		}
		*l.list = kept
	}
	// The setters address the final slices, so they are made after the
	// filtering above has settled each element's index.
	for _, list := range []*[]policy.Mount{&cfg.Filesystem.RW, &cfg.Filesystem.RO} {
		for i := range *list {
			if (*list)[i].ProjectBase != "" {
				m := &(*list)[i]
				set = append(set, func(fd int) { m.FD = fd })
			}
		}
	}
	return files, set, nil
}

// BwrapBindsFD reports whether bwrap has --bind-fd and --ro-bind-fd (0.7 and
// later). The .deb accepts 0.6, so the launcher asks before using them.
func BwrapBindsFD(bwrapPath string) bool {
	out, err := exec.Command(bwrapPath, "--help").Output()
	return err == nil && strings.Contains(string(out), "--ro-bind-fd")
}
