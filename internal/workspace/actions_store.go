// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

// Approved actions run from a copy in <config dir>/actions, written by "sudo
// pshield workspace actions allow" and owned by root, so a sandbox can edit
// the script in the project tree freely: nothing it writes runs on the host.
// An approval's copy is named by what was approved and is never changed.
// Earlier copies are kept for a while (action_copies_kept), so an action
// already running can still load its helpers after a new approval.
//
// The layout is <sha of root>/<action>/<sha of approval>/<file>. Access is
// limited to root and the approving user's group: an action runs as that user
// and only reads, and a script can hold what the project's own mode hides.

const actionStoreName = "actions"

func actionStoreRoot(configDir, root string) string {
	sum := sha256.Sum256([]byte(root))
	return filepath.Join(configDir, actionStoreName, hex.EncodeToString(sum[:8]))
}

// actionStoreID names an approval's copy.
func actionStoreID(a *policy.HookApproval) string {
	data, err := json.Marshal(a)
	if err != nil {
		// Strings and maps of strings always marshal.
		panic(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}

// ActionStorePath returns the directory holding an approval's files, at their
// paths relative to the workspace root.
func ActionStorePath(configDir, root, name string, a *policy.HookApproval) string {
	return filepath.Join(actionStoreRoot(configDir, root), name, actionStoreID(a))
}

// ActionStoreGroup returns the group that may read the workspace's copies:
// the group of the user who ran sudo, else the workspace root's. It is -1
// (leave the group alone) when not running as root.
func ActionStoreGroup(root string) int {
	if os.Geteuid() != 0 {
		return -1
	}
	gid := -1
	if info, err := os.Stat(root); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			gid = int(st.Gid)
		}
	}
	return actionStoreGroup(os.Getenv("SUDO_GID"), gid)
}

func actionStoreGroup(sudoGID string, rootGID int) int {
	if id, err := strconv.Atoi(sudoGID); err == nil && id > 0 {
		return id
	}
	return rootGID
}

// setStoreMode sets p's group and mode explicitly: sudo's umask must not make
// a copy unreadable to the user.
func setStoreMode(p string, mode os.FileMode, gid int) error {
	if gid >= 0 {
		if err := os.Chown(p, -1, gid); err != nil {
			return err
		}
	}
	return os.Chmod(p, mode)
}

func makeStoreDir(d string, gid int) error {
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	return setStoreMode(d, 0o750, gid)
}

// SaveActionFiles copies the approved bytes of files to the store, readable
// by group gid.
func SaveActionFiles(configDir, root, name string, a *policy.HookApproval, files []*LockedFile, gid int) error {
	dest := ActionStorePath(configDir, root, name, a)
	if _, err := os.Lstat(dest); err == nil {
		// Its name is its content, so it is already right. It is the newest
		// copy again, for PruneActionFiles.
		now := time.Now()
		if err := os.Chtimes(dest, now, now); err != nil {
			return fmt.Errorf("write action store: %w", err)
		}
		return nil
	}
	top := filepath.Join(configDir, actionStoreName)
	if err := os.MkdirAll(top, 0o755); err != nil {
		return fmt.Errorf("create action store: %w", err)
	}
	if err := os.Chmod(top, 0o755); err != nil {
		return fmt.Errorf("create action store: %w", err)
	}
	tmp := dest + ".tmp"
	for _, d := range []string{filepath.Dir(filepath.Dir(dest)), filepath.Dir(dest)} {
		if err := makeStoreDir(d, gid); err != nil {
			return fmt.Errorf("create action store: %w", err)
		}
	}
	if err := os.RemoveAll(tmp); err != nil {
		return fmt.Errorf("create action store: %w", err)
	}
	if err := makeStoreDir(tmp, gid); err != nil {
		return fmt.Errorf("create action store: %w", err)
	}
	for _, f := range files {
		p := filepath.Join(tmp, f.Path)
		for d := filepath.Dir(p); d != tmp; d = filepath.Dir(d) {
			if err := makeStoreDir(d, gid); err != nil {
				return fmt.Errorf("create action store: %w", err)
			}
		}
		mode := os.FileMode(0o440)
		if f.Exec {
			mode = 0o550
		}
		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			return fmt.Errorf("write action store: %w", err)
		}
		if err := setStoreMode(p, mode, gid); err != nil {
			return fmt.Errorf("write action store: %w", err)
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		return fmt.Errorf("write action store: %w", err)
	}
	return nil
}

// PruneActionFiles removes the action's copies other than current and the
// keep most recent others.
func PruneActionFiles(configDir, root, name string, current *policy.HookApproval, keep int) error {
	dir := filepath.Join(actionStoreRoot(configDir, root), name)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	type copyInfo struct {
		name string
		at   time.Time
	}
	var earlier []copyInfo
	for _, e := range entries {
		switch {
		case e.Name() == actionStoreID(current):
		case strings.HasSuffix(e.Name(), ".tmp"):
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		default:
			info, err := e.Info()
			if err != nil {
				return err
			}
			earlier = append(earlier, copyInfo{e.Name(), info.ModTime()})
		}
	}
	sort.SliceStable(earlier, func(i, j int) bool { return earlier[i].at.After(earlier[j].at) })
	for i, c := range earlier {
		if i >= keep {
			if err := os.RemoveAll(filepath.Join(dir, c.name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemoveOtherActionFiles removes the copies of every action not in names.
func RemoveOtherActionFiles(configDir, root string, names []string) error {
	dir := actionStoreRoot(configDir, root)
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	wanted := make(map[string]bool, len(names))
	for _, n := range names {
		wanted[n] = true
	}
	for _, e := range entries {
		if !wanted[e.Name()] {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// RemoveActionFiles removes all of a workspace's copies.
func RemoveActionFiles(configDir, root string) error {
	return os.RemoveAll(actionStoreRoot(configDir, root))
}
