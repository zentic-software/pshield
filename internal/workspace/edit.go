// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

// MountEdit reports what AppendMounts or RemoveMounts did with one entry.
type MountEdit struct {
	Path string // the entry: as given (add) or as written in the file (remove)
	File string // the config file it was added to, removed from, or found in
	// Done is false when the entry was left alone: for add, it is already in
	// File; for remove, it is in File but not in the file asked for.
	Done bool
}

// AppendMounts adds paths to append.filesystem.<mode> ("rw" or "ro") of a
// workspace config file, preserving comments and unrelated content. file is
// the root config file ("") or one it includes, by name. Paths already
// present in any of the workspace's config files (as a scalar entry naming the
// same location — see canonicalMountPath, so "{project_root}/x" and "<root>/x"
// are the same) are skipped and reported where they are, so the call is
// idempotent. The edited set of files is validated with the same strict
// loader and .pshield guard the launcher uses before anything is written, so
// the command can never leave behind a config that would fail the next run
// (e.g. because another file sets overwrite.filesystem.<mode>).
//
// Editing needs no root: the files live in the user's project tree and are
// only honored when the workspace is registered (which does require root).
func AppendMounts(root, file, mode string, paths []string, expand func(string) string) ([]MountEdit, error) {
	if err := checkMode(mode); err != nil {
		return nil, err
	}
	ed, err := openEditor(root)
	if err != nil {
		return nil, err
	}
	target, err := ed.target(file)
	if err != nil {
		return nil, err
	}

	var edits []MountEdit
	for _, path := range paths {
		if d := ed.holding(mode, path, seqHasScalar); d != nil {
			edits = append(edits, MountEdit{Path: path, File: d.path})
			continue
		}
		fs := ensureMapping(ensureMapping(target.doc.Content[0], "append"), "filesystem")
		if fs == nil {
			return nil, fmt.Errorf("%s: append.filesystem is not a mapping", target.path)
		}
		seq := findValue(fs, mode)
		if seq == nil {
			seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			fs.Content = append(fs.Content, strNode(mode), seq)
		}
		if seq.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("%s: append.filesystem.%s is not a sequence", target.path, mode)
		}
		seq.Content = append(seq.Content, strNode(path))
		seq.Style = 0 // block style: one "- path" per line
		target.changed = true
		edits = append(edits, MountEdit{Path: path, File: target.path, Done: true})
	}
	return edits, ed.write(expand)
}

// RemoveMounts removes paths from append.filesystem.<mode> of the workspace's
// config files: of every file holding them, or with file set (the root config
// file's name or an included one) of that file only, reporting entries found
// in another file instead. An entry matches when it is a scalar naming the
// same location as the path, or a {host, sandbox} mapping whose host does
// (compared via canonicalMountPath, so removing "<root>/x" also removes a
// "{project_root}/x" entry). Emptied sequences/sections are pruned so the file
// does not accumulate "rw: []" husks. Paths found nowhere are not reported.
func RemoveMounts(root, file, mode string, paths []string, expand func(string) string) ([]MountEdit, error) {
	if err := checkMode(mode); err != nil {
		return nil, err
	}
	ed, err := openEditor(root)
	if err != nil {
		return nil, err
	}
	docs := ed.docs
	if file != "" {
		target, err := ed.target(file)
		if err != nil {
			return nil, err
		}
		docs = []*configDoc{target}
	}

	want := make(map[string]bool, len(paths))
	for _, path := range paths {
		want[canonicalMountPath(path, root)] = true
	}
	found := make(map[string]bool, len(paths))
	var edits []MountEdit
	for _, d := range docs {
		for _, h := range d.removeMounts(mode, want, root) {
			found[canonicalMountPath(h, root)] = true
			edits = append(edits, MountEdit{Path: h, File: d.path, Done: true})
		}
	}
	if file != "" {
		for _, path := range paths {
			if found[canonicalMountPath(path, root)] {
				continue
			}
			if d := ed.holding(mode, path, seqHasHost); d != nil {
				edits = append(edits, MountEdit{Path: path, File: d.path})
			}
		}
	}
	return edits, ed.write(expand)
}

// removeMounts deletes the append.filesystem.<mode> entries of d whose host
// is in want (canonical form), pruning emptied sections, and returns their
// hosts as written.
func (d *configDoc) removeMounts(mode string, want map[string]bool, root string) []string {
	top := d.doc.Content[0]
	appendNode := findValue(top, "append")
	if appendNode == nil || appendNode.Kind != yaml.MappingNode {
		return nil
	}
	fs := findValue(appendNode, "filesystem")
	if fs == nil || fs.Kind != yaml.MappingNode {
		return nil
	}
	seq := findValue(fs, mode)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	var kept []*yaml.Node
	var removed []string
	for _, item := range seq.Content {
		if h := mountHost(item); h != "" && want[canonicalMountPath(h, root)] {
			removed = append(removed, h)
			continue
		}
		kept = append(kept, item)
	}
	if len(removed) == 0 {
		return nil
	}
	d.changed = true
	seq.Content = kept
	if len(seq.Content) == 0 {
		deleteKey(fs, mode)
	}
	if len(fs.Content) == 0 {
		deleteKey(appendNode, "filesystem")
	}
	if len(appendNode.Content) == 0 {
		deleteKey(top, "append")
	}
	return removed
}

func checkMode(mode string) error {
	if mode != "rw" && mode != "ro" {
		return fmt.Errorf("mode must be rw or ro, got %q", mode)
	}
	return nil
}

// editor holds a workspace's config files as yaml.Node documents, root file
// first, then its includes in order.
type editor struct {
	root string
	docs []*configDoc
}

// configDoc is one config file being edited: its path, the mode to write it
// back with, the document (whose first child is a mapping), and, for a file
// holding only comments (which yaml.v3 parses as empty, dropping them), the
// text bytes must keep in front.
type configDoc struct {
	path    string
	perm    os.FileMode
	lead    []byte
	doc     *yaml.Node
	changed bool
}

// openEditor loads the workspace's config files for editing. The existing
// set must itself be valid — editing a broken config would only bury the
// original error.
func openEditor(root string) (*editor, error) {
	cfg, err := LoadConfig(root)
	if err != nil {
		return nil, err
	}
	ed := &editor{root: root}
	for _, f := range cfg.Files() {
		d, err := readDoc(f.path)
		if err != nil {
			return nil, err
		}
		ed.docs = append(ed.docs, d)
	}
	return ed, nil
}

// target returns the file named file: the root config file for "" or its
// own name, otherwise a file the root includes. The editors never add a file
// to include:, so which files load stays decided in the root file alone.
func (ed *editor) target(file string) (*configDoc, error) {
	if file == "" {
		return ed.docs[0], nil
	}
	for _, d := range ed.docs {
		if filepath.Base(d.path) == file {
			return d, nil
		}
	}
	return nil, fmt.Errorf("%s is not in the include: list of %s; add it there first", file, ed.docs[0].path)
}

// holding returns the first file whose append.filesystem.<mode> has an entry
// for path according to has, or nil.
func (ed *editor) holding(mode, path string, has func(seq *yaml.Node, value, root string) bool) *configDoc {
	for _, d := range ed.docs {
		fs := findValue(d.doc.Content[0], "append")
		if fs != nil {
			fs = findValue(fs, "filesystem")
		}
		if fs == nil || fs.Kind != yaml.MappingNode {
			continue
		}
		if seq := findValue(fs, mode); seq != nil && seq.Kind == yaml.SequenceNode && has(seq, path, ed.root) {
			return d
		}
	}
	return nil
}

// readDoc reads the config file at p (synthesizing an empty mapping for a
// missing or empty file).
func readDoc(p string) (*configDoc, error) {
	d := &configDoc{path: p, perm: 0o644}
	data, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	if err == nil {
		if fi, statErr := os.Stat(p); statErr == nil {
			d.perm = fi.Mode().Perm()
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		d.lead = policy.CommentLead(data)
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: root node is not a mapping", p)
	}
	d.doc = &doc
	return d, nil
}

// write validates the edited files together with the unchanged ones (strict
// schema, append/overwrite conflicts within and across files, plain-file
// checks, .pshield guard) and only then writes the changed ones, creating
// <root>/.pshield if needed.
func (ed *editor) write(expand func(string) string) error {
	candidate := make(map[string][]byte)
	for _, d := range ed.docs {
		if !d.changed {
			continue
		}
		out, err := yaml.Marshal(d.doc)
		if err != nil {
			return fmt.Errorf("marshal %s: %w", d.path, err)
		}
		candidate[d.path] = append(d.lead, out...)
	}
	if len(candidate) == 0 {
		return nil
	}
	cfg, err := load(ed.root, candidate)
	if err != nil {
		return err
	}
	if err := cfg.CheckFilesystemMounts(ed.root, expand); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(ed.root, ConfigDir), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Join(ed.root, ConfigDir), err)
	}
	for _, d := range ed.docs {
		if out, ok := candidate[d.path]; ok {
			if err := policy.WriteFileAtomic(d.path, out, d.perm); err != nil {
				return err
			}
		}
	}
	return nil
}

// findValue returns the value node for key in a mapping node, or nil.
func findValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// ensureMapping returns the mapping value for key in m, creating it if absent.
// Returns nil if m is nil or the existing value is not a mapping.
func ensureMapping(m *yaml.Node, key string) *yaml.Node {
	if m == nil {
		return nil
	}
	v := findValue(m, key)
	if v == nil {
		v = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		m.Content = append(m.Content, strNode(key), v)
		return v
	}
	// "append:" with no body decodes as a null scalar; treat it as empty.
	if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
		*v = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	if v.Kind != yaml.MappingNode {
		return nil
	}
	return v
}

func deleteKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

// seqHasHost reports whether seq has an entry (scalar, or mapping by its
// host) naming the same location as value.
func seqHasHost(seq *yaml.Node, value, root string) bool {
	want := canonicalMountPath(value, root)
	for _, item := range seq.Content {
		if h := mountHost(item); h != "" && canonicalMountPath(h, root) == want {
			return true
		}
	}
	return false
}

func seqHasScalar(seq *yaml.Node, value, root string) bool {
	want := canonicalMountPath(value, root)
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && canonicalMountPath(item.Value, root) == want {
			return true
		}
	}
	return false
}

// canonicalMountPath is the comparison key for a mount entry in the config:
// {project_root} substituted with root and, for plain paths, lexically
// cleaned. Entries starting with $ or ~ are compared as written, since their
// expansion depends on who runs the tool.
func canonicalMountPath(p, root string) string {
	p = ExpandProjectRoot(p, root)
	if strings.HasPrefix(p, "$") || strings.HasPrefix(p, "~") {
		return p
	}
	return filepath.Clean(p)
}

// mountHost returns the host path of a mount entry node (scalar or
// {host, sandbox} mapping), or "" if it has none. A content entry's host: is
// the file its text is combined with, not a mount, so it never matches.
func mountHost(n *yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		return n.Value
	case yaml.MappingNode:
		if findValue(n, "content") != nil {
			return ""
		}
		if h := findValue(n, "host"); h != nil && h.Kind == yaml.ScalarNode {
			return h.Value
		}
	}
	return ""
}

func strNode(v string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
}
