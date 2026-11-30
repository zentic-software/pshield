// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// UserIdentity is the minimal set of fields needed to synthesize a single-user
// /etc/passwd and /etc/group for the sandbox.
//
// The sandbox runs with the host uid (pshield does not unshare the user
// namespace), but the default-deny filesystem omits /etc/passwd, so
// getpwuid(uid) finds no entry and fails. That breaks any tool that resolves
// the current user — ssh-keygen ("No user exists for uid 1000"), git (commit
// author), gpg, and others. Binding a synthetic single-user file fixes this
// universally without disclosing the host's full account roster.
type UserIdentity struct {
	UID      int
	GID      int
	Username string
	Home     string
	Shell    string
	Group    string
}

// CurrentIdentity resolves the invoking user's identity from the OS, with
// fallbacks so it never fails: a numeric username/group when the NSS lookup
// fails, $HOME (or "/") for the home dir, and $SHELL (or /bin/sh) for the
// login shell.
func CurrentIdentity() UserIdentity {
	id := UserIdentity{
		UID:      os.Getuid(),
		GID:      os.Getgid(),
		Username: strconv.Itoa(os.Getuid()),
		Group:    strconv.Itoa(os.Getgid()),
	}
	if u, err := user.Current(); err == nil {
		if u.Username != "" {
			id.Username = u.Username
		}
		id.Home = u.HomeDir
		if g, gerr := user.LookupGroupId(u.Gid); gerr == nil && g.Name != "" {
			id.Group = g.Name
		}
	}
	if id.Home == "" {
		if h := os.Getenv("HOME"); h != "" {
			id.Home = h
		} else {
			id.Home = "/"
		}
	}
	if sh := os.Getenv("SHELL"); sh != "" && filepath.IsAbs(sh) {
		id.Shell = sh
	} else {
		id.Shell = "/bin/sh"
	}
	return id
}

// RenderPasswd returns a minimal /etc/passwd containing root, the invoking
// user, and nobody — enough for getpwuid/getpwnam on the current user without
// exposing the host's real account list. The user line is omitted when the
// invoking uid is 0 (it would duplicate root).
func RenderPasswd(id UserIdentity) string {
	lines := []string{"root:x:0:0:root:/root:/bin/sh"}
	if id.UID != 0 {
		lines = append(lines, fmt.Sprintf("%s:x:%d:%d:%s:%s:%s",
			id.Username, id.UID, id.GID, id.Username, id.Home, id.Shell))
	}
	lines = append(lines, "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin")
	return strings.Join(lines, "\n") + "\n"
}

// RenderGroup returns a minimal /etc/group containing root, the invoking
// user's primary group, and nobody. The group line is omitted when the
// invoking gid is 0 (it would duplicate root).
func RenderGroup(id UserIdentity) string {
	lines := []string{"root:x:0:"}
	if id.GID != 0 {
		lines = append(lines, fmt.Sprintf("%s:x:%d:", id.Group, id.GID))
	}
	lines = append(lines, "nobody:x:65534:")
	return strings.Join(lines, "\n") + "\n"
}

// WriteIdentityFiles writes synthetic passwd and group files for id into the
// run's files dir (named by its run ID, never the token: the files are bound
// at /etc/passwd and /etc/group, and a mount's source path is visible in
// /proc/<pid>/mountinfo), and returns their host paths. Removed with the
// directory at exit.
func WriteIdentityFiles(dir string, id UserIdentity) (passwdPath, groupPath string, err error) {
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create identity dir: %w", err)
	}
	passwdPath = filepath.Join(dir, "passwd")
	groupPath = filepath.Join(dir, "group")
	if err = os.WriteFile(passwdPath, []byte(RenderPasswd(id)), 0o644); err != nil {
		return "", "", fmt.Errorf("write synthetic passwd: %w", err)
	}
	if err = os.WriteFile(groupPath, []byte(RenderGroup(id)), 0o644); err != nil {
		os.Remove(passwdPath) //nolint:errcheck
		return "", "", fmt.Errorf("write synthetic group: %w", err)
	}
	return passwdPath, groupPath, nil
}
