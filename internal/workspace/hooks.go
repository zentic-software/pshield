// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

// Hooks is a command rule's hooks: section: commands run unsandboxed on the
// host before (pre) and after (post) the matched invocation.
//
// Hooks are host code execution chosen by a file in the project tree, so a
// rule's hooks run only once approved with "sudo pshield workspace hooks
// allow", which records a hash of the rule (RuleHash) and of every locked
// file (Locks) in /etc/pshield/config.yaml. Any change refuses the launch of
// that one command until approved again (CheckHooks).
//
// Lock lists files whose content the hooks depend on. They are checked when
// the command launches and copied into a snapshot no sandbox can reach; a
// {locked:PATH} argument reads that copy (see ExpandHookArg).
type Hooks struct {
	Lock []string `yaml:"lock" json:"lock,omitempty"`
	Pre  []Hook   `yaml:"pre" json:"pre,omitempty"`
	Post []Hook   `yaml:"post" json:"post,omitempty"`
}

// Hook is one command of a hooks: section.
type Hook struct {
	// Run is the argv, never a shell string. A bare argv[0] is looked up in
	// HookSystemPath only (see LookHookBinary).
	Run HookArgv `yaml:"run" json:"run"`
	// Lock adds files to the rule's lock set (see Hooks.Lock).
	Lock []string `yaml:"lock" json:"lock,omitempty"`
	// Env sets literal variables on top of the user's environment.
	Env map[string]string `yaml:"env" json:"env,omitempty"`
	// Cwd is the working directory, absolute or {project_root}/...; default
	// the workspace root.
	Cwd string `yaml:"cwd" json:"cwd,omitempty"`
	// Timeout is how long the hook may run (DefaultHookTimeout if empty).
	Timeout string `yaml:"timeout" json:"timeout,omitempty"`
}

// HookArgv is a hook's run: list. A scalar is rejected, so a shell is always
// spelled out ([bash, -c, "..."]) and visible in the approved definition.
type HookArgv []string

// UnmarshalYAML accepts only a sequence of strings.
func (a *HookArgv) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("run: must be a list of arguments, e.g. [docker, compose, up] (use [bash, -c, \"...\"] for a shell command)")
	}
	var v []string
	if err := node.Decode(&v); err != nil {
		return err
	}
	*a = v
	return nil
}

const (
	// DefaultHookTimeout is a hook's timeout when it sets none.
	DefaultHookTimeout = 5 * time.Minute
	minHookTimeout     = time.Second
	maxHookTimeout     = time.Hour

	// MaxLockedFileSize caps a locked file: it is read into memory and
	// copied into the snapshot.
	MaxLockedFileSize = 1 << 20

	lockedPrefix = "{locked:"
)

// HookSystemPath is where a bare hook argv[0] is looked up. It is fixed
// rather than the user's PATH, which usually holds directories a sandbox can
// write (~/.local/bin via pip --user, ~/go/bin, node_modules/.bin), and
// rather than sudo's, which differs from the user's: approval and launch
// resolve the same binary. Other binaries need an absolute or
// {project_root}/ path.
var HookSystemPath = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// HasHooks reports whether the rule runs any hook.
func (r *CommandRule) HasHooks() bool {
	return r.Hooks != nil && len(r.Hooks.Pre)+len(r.Hooks.Post) > 0
}

// TimeoutDuration returns the hook's timeout (validated at load time).
func (h *Hook) TimeoutDuration() time.Duration {
	if h.Timeout == "" {
		return DefaultHookTimeout
	}
	d, err := time.ParseDuration(h.Timeout)
	if err != nil {
		return DefaultHookTimeout
	}
	return d
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// validateHooks checks a rule's hooks: section; prefix is "commands[N].".
func validateHooks(p, prefix string, h *Hooks) error {
	if h == nil {
		return nil
	}
	where := fmt.Sprintf("%s: %shooks", p, prefix)
	if len(h.Pre)+len(h.Post) == 0 {
		return fmt.Errorf("%s: needs at least one pre or post hook", where)
	}
	for i, l := range h.Lock {
		if err := checkLockPath(l); err != nil {
			return fmt.Errorf("%s.lock[%d]: %w", where, i, err)
		}
	}
	root := filepath.Dir(filepath.Dir(p))
	for _, phase := range []struct {
		name  string
		hooks []Hook
	}{{"pre", h.Pre}, {"post", h.Post}} {
		for i := range phase.hooks {
			if err := validateHook(&phase.hooks[i]); err != nil {
				return fmt.Errorf("%s.%s[%d]: %w", where, phase.name, i, err)
			}
			if a0 := phase.hooks[i].Run[0]; unlockedWorkspaceProgram(a0, root) {
				return fmt.Errorf("%s.%s[%d]: run: %q is in the workspace and not locked, so a sandbox could change what runs; use %sPATH} or keep it in %s/", where, phase.name, i, a0, lockedPrefix, ConfigDir)
			}
		}
	}
	return nil
}

func validateHook(h *Hook) error { return validateHookTimeout(h, maxHookTimeout) }

// unlockedWorkspaceProgram reports whether a0, a hook's run[0], is a file in
// the workspace outside .pshield/. A sandboxed tool can usually write the
// tree, so it could rewrite the program before the hook runs it on the host.
// Files in .pshield/ are read-only in every sandbox and locked automatically.
func unlockedWorkspaceProgram(a0, root string) bool {
	rel, ok := workspacePath(a0, root)
	return ok && !strings.HasPrefix(rel, ConfigDir+string(filepath.Separator))
}

// workspacePath reports whether a0, a run[0], names root or a path under it,
// and returns that path relative to root. It compares the path as the kernel
// will open it: {project_root} expanded, cleaned, and with the symlinks of
// its existing part resolved, so "//root/x.sh", "/a/./root/x.sh", and a link
// into the tree all count as the workspace.
func workspacePath(a0, root string) (string, bool) {
	c := ExpandProjectRoot(a0, root)
	if !filepath.IsAbs(c) {
		return "", false
	}
	c = filepath.Clean(c)
	if rel, ok := under(c, filepath.Clean(root)); ok {
		return rel, true
	}
	return under(resolveExisting(c), resolveExisting(filepath.Clean(root)))
}

// under returns p relative to root when p is root or below it.
func under(p, root string) (string, bool) {
	if p == root {
		return ".", true
	}
	if rel, ok := strings.CutPrefix(p, root+string(filepath.Separator)); ok {
		return rel, true
	}
	return "", false
}

// resolveExisting resolves the symlinks of the longest existing prefix of p,
// a clean absolute path, and appends the rest unchanged: a program need not
// exist yet when its config is loaded.
func resolveExisting(p string) string {
	rest := ""
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

// validateHookTimeout is validateHook with the longest timeout h may set.
func validateHookTimeout(h *Hook, maxTimeout time.Duration) error {
	if len(h.Run) == 0 || h.Run[0] == "" {
		return fmt.Errorf("run: needs a command")
	}
	if a0 := h.Run[0]; strings.Contains(a0, "/") && !filepath.IsAbs(a0) &&
		!strings.HasPrefix(a0, policy.ProjectRootToken+"/") && !strings.HasPrefix(a0, lockedPrefix) {
		return fmt.Errorf("run: %q must be a bare name (looked up in %s), an absolute path, or start with %s/ or %s", a0, strings.Join(HookSystemPath, ":"), policy.ProjectRootToken, lockedPrefix+"PATH}")
	}
	for _, a := range h.Run {
		if _, err := lockedRefs(a); err != nil {
			return fmt.Errorf("run: %w", err)
		}
	}
	for i, l := range h.Lock {
		if err := checkLockPath(l); err != nil {
			return fmt.Errorf("lock[%d]: %w", i, err)
		}
	}
	for k, v := range h.Env {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("env: %q is not a valid variable name", k)
		}
		if k == policy.SandboxEnvVar || strings.HasPrefix(k, "PSHIELD_") {
			return fmt.Errorf("env: %s is reserved for pshield", k)
		}
		if _, err := lockedRefs(v); err != nil {
			return fmt.Errorf("env.%s: %w", k, err)
		}
	}
	if h.Cwd != "" && !filepath.IsAbs(h.Cwd) && h.Cwd != policy.ProjectRootToken && !strings.HasPrefix(h.Cwd, policy.ProjectRootToken+"/") {
		return fmt.Errorf("cwd: %q must be absolute or start with %s", h.Cwd, policy.ProjectRootToken)
	}
	if h.Timeout != "" {
		d, err := time.ParseDuration(h.Timeout)
		if err != nil {
			return fmt.Errorf("timeout: %w", err)
		}
		if d < minHookTimeout || d > maxTimeout {
			return fmt.Errorf("timeout: %s is out of range (%s-%s)", h.Timeout, minHookTimeout, maxTimeout)
		}
	}
	return nil
}

// checkLockPath validates a locked file's path: relative to the workspace
// root, already clean, inside it, and literal.
func checkLockPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("empty path")
	case filepath.IsAbs(p):
		return fmt.Errorf("%q must be relative to the workspace root", p)
	case filepath.Clean(p) != p || p == ".":
		return fmt.Errorf("%q must be a clean path (no ./, //, or trailing /)", p)
	case p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("%q must be inside the workspace root", p)
	case strings.ContainsAny(p, "*?[{}\x00"):
		return fmt.Errorf("%q must be a literal file path (no globs or braces)", p)
	}
	return nil
}

// lockedRefs returns the paths named by {locked:PATH} tokens in s.
func lockedRefs(s string) ([]string, error) {
	var out []string
	for {
		i := strings.Index(s, lockedPrefix)
		if i < 0 {
			return out, nil
		}
		s = s[i+len(lockedPrefix):]
		j := strings.IndexByte(s, '}')
		if j < 0 {
			return nil, fmt.Errorf("unterminated %s...} in %q", lockedPrefix, lockedPrefix+s)
		}
		if err := checkLockPath(s[:j]); err != nil {
			return nil, fmt.Errorf("%s...}: %w", lockedPrefix, err)
		}
		out = append(out, s[:j])
		s = s[j+1:]
	}
}

// ExpandHookArg substitutes a hook argument, env value, or cwd:
// {locked:PATH} becomes the snapshot copy of PATH under snapshot, and
// {project_root} the workspace root.
func ExpandHookArg(s, root, snapshot string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, lockedPrefix)
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		b.WriteString(filepath.Join(snapshot, s[i+len(lockedPrefix):i+j]))
		s = s[i+j+1:]
	}
	return ExpandProjectRoot(b.String(), root)
}

// LookHookBinary resolves an expanded argv[0]: a path is used as given, a
// bare name is looked up in HookSystemPath.
func LookHookBinary(name string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range HookSystemPath {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%q is not in %s; give its absolute path", name, strings.Join(HookSystemPath, ":"))
}

// Locks returns the rule's lock set, sorted: hooks.lock, each hook's lock,
// every {locked:PATH}, and every regular file in <root>/.pshield/ that a run
// argument names (a hook script kept there is part of what is approved; no
// sandbox can write it, so its original path is safe to read).
func (r *CommandRule) Locks(root string) []string {
	if r.Hooks == nil {
		return nil
	}
	return lockSet(root, r.Hooks.Lock, r.hooks())
}

// lockSet returns lock, each hook's lock, every {locked:PATH} the hooks name,
// and every regular file in <root>/.pshield/ a run argument names, sorted.
func lockSet(root string, lock []string, hooks []Hook) []string {
	set := map[string]bool{}
	for _, l := range lock {
		set[l] = true
	}
	pshieldDir := filepath.Join(root, ConfigDir)
	for _, h := range hooks {
		for _, l := range h.Lock {
			set[l] = true
		}
		cwd := root
		if h.Cwd != "" {
			cwd = filepath.Clean(ExpandProjectRoot(h.Cwd, root))
		}
		var texts []string
		texts = append(texts, h.Run...)
		for _, v := range h.Env {
			texts = append(texts, v)
		}
		for _, a := range texts {
			refs, _ := lockedRefs(a)
			for _, l := range refs {
				set[l] = true
			}
			if len(refs) > 0 {
				continue
			}
			cands := []string{a}
			if i := strings.IndexByte(a, '='); i >= 0 {
				cands = append(cands, a[i+1:])
			}
			for _, c := range cands {
				c = ExpandProjectRoot(c, root)
				if c == "" {
					continue
				}
				if !filepath.IsAbs(c) {
					c = filepath.Join(cwd, c)
				}
				c = filepath.Clean(c)
				if !strings.HasPrefix(c, pshieldDir+string(filepath.Separator)) {
					continue
				}
				if info, err := os.Lstat(c); err == nil && info.Mode().IsRegular() {
					if rel, err := filepath.Rel(root, c); err == nil {
						set[rel] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

// hooks returns the rule's pre hooks, then its post hooks.
func (r *CommandRule) hooks() []Hook {
	if r.Hooks == nil {
		return nil
	}
	return append(append([]Hook{}, r.Hooks.Pre...), r.Hooks.Post...)
}

// RuleHash identifies a rule's hooks for approval: the SHA-256 of the
// canonical JSON of its match patterns and hooks: section as written (so
// comments, formatting, and the file the rule sits in do not matter, while a
// wider match is a new grant).
func (r *CommandRule) RuleHash() string {
	data, err := json.Marshal(struct {
		Match []string `json:"match"`
		Hooks *Hooks   `json:"hooks"`
	}{r.Match, r.Hooks})
	if err != nil {
		// Strings, lists, and maps of strings always marshal.
		panic(err)
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LockedFile is a locked file as read for a check: its content, read once,
// is what is hashed and what the snapshot holds.
type LockedFile struct {
	Path string // relative to the workspace root
	Data []byte
	Exec bool // any execute bit set: kept in the snapshot, and part of Sum
}

// Sum is the file's approval hash: "sha256:<hex of content>", plus " +x"
// for an executable, so a chmod by a sandbox counts as a change.
func (f *LockedFile) Sum() string {
	sum := sha256.Sum256(f.Data)
	s := "sha256:" + hex.EncodeToString(sum[:])
	if f.Exec {
		s += " +x"
	}
	return s
}

// LockedFileError is a locked file that cannot be read safely. Approving
// again does not help until the file is fixed.
type LockedFileError struct {
	Path    string
	Missing bool
	Reason  string
}

func (e *LockedFileError) Error() string { return e.Path + ": " + e.Reason }

// ReadLockedFile reads root/rel without following any symlink below root:
// every directory on the way is opened with O_NOFOLLOW relative to the one
// before, and the file must be a regular file of at most MaxLockedFileSize.
// "sudo pshield workspace hooks allow" reads these files as root inside a
// tree a sandbox can write, so a symlink must never redirect it (to
// /etc/shadow, say).
func ReadLockedFile(root, rel string) (*LockedFile, error) {
	// O_NONBLOCK: a FIFO planted in its place must not block the open.
	f, info, err := openLockedFile(root, rel, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck
	data, err := readLockedData(f, rel)
	if err != nil {
		return nil, err
	}
	return &LockedFile{Path: rel, Data: data, Exec: info.Mode()&0o111 != 0}, nil
}

// lockedFail is a LockedFileError for path rel.
func lockedFail(rel string, missing bool, format string, args ...any) error {
	return &LockedFileError{Path: rel, Missing: missing, Reason: fmt.Sprintf(format, args...)}
}

// openLockedFile opens root/rel without following any symlink below root and
// requires a regular file of at most MaxLockedFileSize.
func openLockedFile(root, rel string, flags int) (*os.File, os.FileInfo, error) {
	if err := checkLockPath(rel); err != nil {
		return nil, nil, lockedFail(rel, false, "%v", err)
	}
	dirfd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open workspace root %s: %w", root, err)
	}
	parts := strings.Split(rel, "/")
	for i, part := range parts[:len(parts)-1] {
		fd, err := syscall.Openat(dirfd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(dirfd) //nolint:errcheck
		if err != nil {
			dir := strings.Join(parts[:i+1], "/")
			switch {
			case errors.Is(err, syscall.ENOENT):
				return nil, nil, lockedFail(rel, true, "does not exist")
			case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
				return nil, nil, lockedFail(rel, false, "%s is a symlink or not a directory; locked files must be reached without symlinks", dir)
			}
			return nil, nil, lockedFail(rel, false, "open %s: %v", dir, err)
		}
		dirfd = fd
	}
	fd, err := syscall.Openat(dirfd, parts[len(parts)-1], flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	syscall.Close(dirfd) //nolint:errcheck
	if err != nil {
		switch {
		case errors.Is(err, syscall.ENOENT):
			return nil, nil, lockedFail(rel, true, "does not exist")
		case errors.Is(err, syscall.ELOOP):
			return nil, nil, lockedFail(rel, false, "is a symlink; locked files must be regular files")
		}
		return nil, nil, lockedFail(rel, false, "open: %v", err)
	}
	f := os.NewFile(uintptr(fd), rel)
	info, err := f.Stat()
	if err != nil {
		f.Close() //nolint:errcheck
		return nil, nil, lockedFail(rel, false, "stat: %v", err)
	}
	if !info.Mode().IsRegular() {
		f.Close() //nolint:errcheck
		return nil, nil, lockedFail(rel, false, "is not a regular file")
	}
	if info.Size() > MaxLockedFileSize {
		f.Close() //nolint:errcheck
		return nil, nil, lockedFail(rel, false, "is larger than %d KiB", MaxLockedFileSize>>10)
	}
	return f, info, nil
}

func readLockedData(f *os.File, rel string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, MaxLockedFileSize+1))
	if err != nil {
		return nil, lockedFail(rel, false, "read: %v", err)
	}
	if len(data) > MaxLockedFileSize {
		return nil, lockedFail(rel, false, "is larger than %d KiB", MaxLockedFileSize>>10)
	}
	return data, nil
}

// RewriteLockedFile replaces the content of root/rel, in place, when it still
// holds old. It runs as root under "actions allow", in a tree a sandbox can
// write, so the file is reached without symlinks, read and written through
// one descriptor, and refused if it has a second hard link. Owner and mode
// stay as they are.
func RewriteLockedFile(root, rel string, old, content []byte) error {
	f, info, err := openLockedFile(root, rel, syscall.O_RDWR|syscall.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return lockedFail(rel, false, "has %d hard links; it must have exactly one", st.Nlink)
	}
	cur, err := readLockedData(f, rel)
	if err != nil {
		return err
	}
	if !bytes.Equal(cur, old) {
		return lockedFail(rel, false, "changed while it was being approved; run approval again")
	}
	if _, err := f.WriteAt(content, 0); err != nil {
		return lockedFail(rel, false, "write: %v", err)
	}
	if err := f.Truncate(int64(len(content))); err != nil {
		return lockedFail(rel, false, "write: %v", err)
	}
	return nil
}

// ReadLocks reads every file of the rule's lock set.
func (r *CommandRule) ReadLocks(root string) ([]*LockedFile, error) {
	return readLocks(root, r.Locks(root))
}

// readLocks reads each file of a lock set.
func readLocks(root string, locks []string) ([]*LockedFile, error) {
	var out []*LockedFile
	for _, rel := range locks {
		f, err := ReadLockedFile(root, rel)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// Approval returns the record "hooks allow" stores for the rule, from its
// locked files as read by ReadLocks.
func (r *CommandRule) Approval(files []*LockedFile) policy.HookApproval {
	return newApproval(r.RuleHash(), files)
}

// newApproval is the record of an approved hash and its locked files.
func newApproval(hash string, files []*LockedFile) policy.HookApproval {
	a := policy.HookApproval{Rule: hash}
	for _, f := range files {
		if a.Files == nil {
			a.Files = map[string]string{}
		}
		a.Files[f.Path] = f.Sum()
	}
	return a
}

// HookError is why a rule's hooks may not run. Hint says what to do.
type HookError struct {
	Reason string
	Hint   string
}

func (e *HookError) Error() string { return e.Reason }

// approveHint is the command that approves a workspace's hooks.
const approveHint = "sudo pshield workspace hooks allow"

// approvalWords is what checkApproval says about what it checks.
type approvalWords struct {
	notApproved  string // the hash has no approval
	since        string // follows "<path> has changed"
	filesChanged string // the lock set itself changed
	hint         string // the command that approves
}

var hookWords = approvalWords{
	notApproved:  "these hooks are not approved (they are new, or changed since they were approved)",
	since:        "since the hooks were approved",
	filesChanged: "the hooks' locked files have changed since they were approved",
	hint:         approveHint,
}

// CheckHooks verifies a rule's hooks against the workspace's approvals and
// returns its locked files, read once: the bytes that were checked are the
// ones the snapshot must hold. A *HookError says why the hooks may not run.
func (r *CommandRule) CheckHooks(root string, approvals []policy.HookApproval) ([]*LockedFile, error) {
	return checkApproval(r.RuleHash(), approvals, hookWords, func(*policy.HookApproval) ([]*LockedFile, error) {
		return r.ReadLocks(root)
	})
}

// checkApproval finds the approval of hash and compares the locked files,
// which read reads once, with it.
func checkApproval(hash string, approvals []policy.HookApproval, w approvalWords, read func(*policy.HookApproval) ([]*LockedFile, error)) ([]*LockedFile, error) {
	var approved *policy.HookApproval
	for i := range approvals {
		if approvals[i].Rule == hash {
			approved = &approvals[i]
			break
		}
	}
	if approved == nil {
		return nil, &HookError{Reason: w.notApproved, Hint: "review and approve them with: " + w.hint}
	}
	files, err := read(approved)
	if err != nil {
		var lf *LockedFileError
		if errors.As(err, &lf) {
			if lf.Missing {
				return nil, &HookError{Reason: lf.Error(), Hint: "restore it, or edit the rule, then approve again with: " + w.hint}
			}
			return nil, &HookError{Reason: lf.Error(), Hint: "fix it first: approving refuses it too"}
		}
		return nil, err
	}
	for _, f := range files {
		if approved.Files[f.Path] != f.Sum() {
			return nil, &HookError{Reason: f.Path + " has changed " + w.since, Hint: "review and approve again with: " + w.hint}
		}
	}
	if len(approved.Files) != len(files) {
		return nil, &HookError{Reason: w.filesChanged, Hint: "review and approve again with: " + w.hint}
	}
	return files, nil
}

// File returns the config file the rule was read from.
func (r *CommandRule) File() string { return r.file }
