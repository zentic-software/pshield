// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strings"
)

// The tool runs through the path it was found at on the host PATH
// (Options.ToolPath), not its symlink-resolved file, so argv[0] carries the
// name a multi-call binary dispatches on: cargo and rustc as links to rustup,
// ccache's compiler links, busybox applets, clang++. Only the resolved file is
// mounted, so toolPathLinks checks, against the mounts already in args, that
// the path reaches that same file inside the sandbox, and lists the symlinks
// bwrap must create on the way. When it cannot show that, the tool runs by its
// resolved path, as it always did.

// maxSymlinks is the kernel's limit on symlinks followed in one lookup.
const maxSymlinks = 40

const (
	opNone   = iota
	opBind   // a host file or directory bound at dst
	opTmpfs  // an empty directory, filled by later operations
	opOpaque // a mount whose content is not the host's: proc, dev
	opDir    // a directory bwrap creates if missing
)

// bwrapOps lists, for each option BuildBwrapArgs emits, its argument count
// and what it does to the tree. An option missing here makes toolPathLinks
// give up, so a new one must be added (TestToolPathLinks_ModelsEveryOption).
var bwrapOps = map[string]struct{ nargs, kind int }{
	"--unshare-net": {0, opNone},
	"--unshare-pid": {0, opNone},
	"--unshare-uts": {0, opNone},
	"--unshare-ipc": {0, opNone},
	"--clearenv":    {0, opNone},
	"--setenv":      {2, opNone},
	"--tmpfs":       {1, opTmpfs},
	"--proc":        {1, opOpaque},
	"--dev":         {1, opOpaque},
	"--dir":         {1, opDir},
	"--bind":        {2, opBind},
	"--ro-bind":     {2, opBind},
	"--dev-bind":    {2, opBind},
	// A project mount bound from a descriptor: what is mounted is not a path
	// the model can follow, so it is opaque.
	"--bind-fd":    {2, opOpaque},
	"--ro-bind-fd": {2, opOpaque},
}

type sandboxOp struct {
	kind     int
	src, dst string
}

// parseOps returns the tree operations in args, up to the command separator.
func parseOps(args []string) ([]sandboxOp, bool) {
	var ops []sandboxOp
	for i := 0; i < len(args) && args[i] != "--"; {
		spec, known := bwrapOps[args[i]]
		if !known || i+spec.nargs >= len(args) {
			return nil, false
		}
		if spec.kind != opNone {
			dst := args[i+spec.nargs]
			if !filepath.IsAbs(dst) {
				return nil, false
			}
			op := sandboxOp{kind: spec.kind, dst: filepath.Clean(dst)}
			if spec.nargs == 2 {
				op.src = args[i+1]
			}
			ops = append(ops, op)
		}
		i += 1 + spec.nargs
	}
	return ops, true
}

const (
	nodeMissing = iota
	nodeDir
	nodeFile
	nodeLink
)

// sandboxView answers lstat inside the sandbox that ops build, reading the
// host through the bind mounts. Where nothing is mounted (bwrap's root, a
// tmpfs) it plans a symlink wherever the host has one, so the resolution
// follows the host's.
type sandboxView struct {
	ops   []sandboxOp
	links map[string]string
	order []string
	// provisional directories exist only if bwrap creates something below
	// them; after is the index of the first operation that can.
	provisional []struct {
		dir   string
		after int
	}
}

// within reports whether p is dir or lies under it.
func within(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// lstat describes the sandbox path p, whose ancestors are directories in
// the sandbox. host is the host file behind a nodeFile.
func (v *sandboxView) lstat(p string) (kind int, target, host string) {
	if p == "/" {
		return nodeDir, "", ""
	}
	// The last mount at or above p is what p shows: it hides every earlier
	// one below it.
	gov := -1
	for i, op := range v.ops {
		if op.kind != opDir && within(p, op.dst) {
			gov = i
		}
	}
	empty := gov < 0 || v.ops[gov].kind == opTmpfs && p != v.ops[gov].dst
	// A later operation below p makes bwrap create or enter p as a directory.
	nested := false
	switch {
	case empty:
		if t, ok := v.links[p]; ok {
			return nodeLink, t, ""
		}
		for _, op := range v.ops[gov+1:] {
			if within(op.dst, p) {
				return nodeDir, "", ""
			}
		}
		// Nothing is at p yet. Read the host there only if its parent is
		// the same directory on the host.
		parent := filepath.Dir(p)
		if real, err := filepath.EvalSymlinks(parent); err != nil || real != parent {
			return nodeMissing, "", ""
		}
		host = p
	case v.ops[gov].kind == opBind:
		op := v.ops[gov]
		// bwrap binds the source with its symlinks resolved.
		src, err := filepath.EvalSymlinks(op.src)
		if err != nil {
			return nodeMissing, "", ""
		}
		rel, err := filepath.Rel(op.dst, p)
		if err != nil {
			return nodeMissing, "", ""
		}
		host = filepath.Join(src, rel)
		for _, later := range v.ops[gov+1:] {
			if later.dst != p && within(later.dst, p) {
				nested = true
			}
		}
	case p == v.ops[gov].dst:
		return nodeDir, "", ""
	default:
		return nodeMissing, "", ""
	}

	fi, err := os.Lstat(host)
	switch {
	case err != nil:
		return nodeMissing, "", ""
	case fi.Mode()&os.ModeSymlink != 0:
		if nested {
			// bwrap would mount through the link: not modelled.
			return nodeMissing, "", ""
		}
		t, err := os.Readlink(host)
		if err != nil {
			return nodeMissing, "", ""
		}
		if empty {
			v.links[p] = t
			v.order = append(v.order, p)
		}
		return nodeLink, t, ""
	case fi.IsDir():
		if empty {
			v.provisional = append(v.provisional, struct {
				dir   string
				after int
			}{p, gov + 1})
		}
		return nodeDir, "", ""
	case fi.Mode().IsRegular() && !empty:
		return nodeFile, "", host
	}
	return nodeMissing, "", ""
}

// resolve follows path inside the sandbox the way the kernel does and
// returns the host path of the regular file it reaches.
func (v *sandboxView) resolve(path string) (host string, ok bool) {
	dest, rest := "/", path
	links := 0
	for rest != "" {
		var comp string
		comp, rest, _ = strings.Cut(rest, "/")
		switch comp {
		case "", ".":
			continue
		case "..":
			dest = filepath.Dir(dest)
			continue
		}
		next := filepath.Join(dest, comp)
		kind, target, h := v.lstat(next)
		switch kind {
		case nodeDir:
			dest, host = next, ""
		case nodeFile:
			if strings.Trim(rest, "/") != "" {
				return "", false
			}
			dest, host = next, h
		case nodeLink:
			if links++; links > maxSymlinks {
				return "", false
			}
			if filepath.IsAbs(target) {
				dest = "/"
			}
			if rest == "" {
				rest = target
			} else {
				rest = target + "/" + rest
			}
		default:
			return "", false
		}
	}
	return host, host != ""
}

// toolPathLinks reports whether toolPath, run inside the sandbox that args
// build, reaches the same file as realBinary. If so it returns the
// (target, link) pairs to create with --symlink, in order.
func toolPathLinks(args []string, toolPath, realBinary string) ([][2]string, bool) {
	if toolPath == "" || toolPath == realBinary || !filepath.IsAbs(toolPath) || !filepath.IsAbs(realBinary) {
		return nil, false
	}
	ops, ok := parseOps(args)
	if !ok {
		return nil, false
	}
	v := &sandboxView{ops: ops, links: map[string]string{}}
	host, ok := v.resolve(toolPath)
	if !ok {
		return nil, false
	}
	got, err := os.Stat(host)
	if err != nil {
		return nil, false
	}
	want, err := os.Stat(realBinary)
	if err != nil || !os.SameFile(got, want) {
		return nil, false
	}
	// A directory the lookup passed through where nothing is mounted exists
	// only if bwrap makes it as the parent of a link or a mount point.
	for _, d := range v.provisional {
		made := false
		for _, l := range v.order {
			made = made || strings.HasPrefix(l, d.dir+"/")
		}
		for _, op := range ops[d.after:] {
			made = made || strings.HasPrefix(op.dst, d.dir+"/")
		}
		if !made {
			return nil, false
		}
	}
	links := make([][2]string, 0, len(v.order))
	for _, l := range v.order {
		links = append(links, [2]string{v.links[l], l})
	}
	return links, true
}
