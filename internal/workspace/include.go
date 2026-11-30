// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"
	"sort"

	"github.com/zentic-software/pshield/internal/policy"
)

// mergeFiles merges the root config file (files[0]) and the files it
// includes, in include: order, so that they behave as one file: splitting a
// config never changes what it means.
//
//   - append: lists are unioned, so their order does not matter;
//   - overwrite: a field may be set in one file only, and a field may not be
//     under append: in one file and overwrite: in another (the same rule as
//     within a file), so nothing depends on which file comes last;
//   - commands: rules are concatenated in file order (the root file's first),
//     which keeps "first match wins" well defined;
//   - actions: entries are collected, and a name defined twice is an error.
//
// The result keeps files (see Config.Files) so errors and listings can name
// the file an entry comes from.
func mergeFiles(files []*Config) (*Config, error) {
	if err := checkFileConflicts(files); err != nil {
		return nil, err
	}
	merged := &Config{Include: files[0].Include, path: files[0].path, files: files}
	for _, f := range files {
		mergeSection(&merged.Append, &f.Append)
		mergeSection(&merged.Overwrite, &f.Overwrite)
		for _, r := range f.Commands {
			rule := CommandRule{Match: r.Match, Hooks: r.Hooks, file: r.file}
			mergeSection(&rule.Append, &r.Append)
			mergeSection(&rule.Overwrite, &r.Overwrite)
			merged.Commands = append(merged.Commands, rule)
		}
		for name, a := range f.Actions {
			if merged.Actions == nil {
				merged.Actions = map[string]*Action{}
			}
			merged.Actions[name] = a
		}
	}
	return merged, nil
}

// checkFileConflicts applies checkConflicts across files, and rejects an
// environment.overwrite key under append: in two files (one map in one file
// cannot hold a key twice either).
func checkFileConflicts(files []*Config) error {
	for j := 1; j < len(files); j++ {
		b := files[j]
		for _, a := range files[:j] {
			for _, name := range b.ActionNames() {
				if a.Actions[name] != nil {
					return fmt.Errorf("%s: actions.%s is also defined in %s; define it in one file", b.path, name, a.path)
				}
			}
			for _, f := range sectionFields {
				switch {
				case f.set(&a.Overwrite) && f.set(&b.Overwrite):
					return fmt.Errorf("%s: overwrite.%s is also set in %s; set it in one file", b.path, f.name, a.path)
				case f.set(&a.Append) && f.set(&b.Overwrite):
					return fmt.Errorf("%s: overwrite.%s conflicts with append.%s in %s; pick one", b.path, f.name, f.name, a.path)
				case f.set(&a.Overwrite) && f.set(&b.Append):
					return fmt.Errorf("%s: append.%s conflicts with overwrite.%s in %s; pick one", b.path, f.name, f.name, a.path)
				}
			}
			keys := make([]string, 0, len(b.Append.Environment.Overwrite))
			for k := range b.Append.Environment.Overwrite {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if _, ok := a.Append.Environment.Overwrite[k]; ok {
					return fmt.Errorf("%s: append.environment.overwrite.%s is also set in %s; set it in one file", b.path, k, a.path)
				}
			}
		}
	}
	return nil
}

// mergeSection merges src into dst, copying, so dst never shares storage with
// src. Lists are unioned; checkFileConflicts has made sure no overwrite:
// field is set twice, so for those the union is simply the one file's value.
// A field set in either stays set (non-nil), so an explicit empty list keeps
// its meaning.
func mergeSection(dst, src *Section) {
	dst.Network.Allow = unionStrings(dst.Network.Allow, src.Network.Allow)
	if v := src.Network.KeepProxyEnvOnShareNet; v != nil {
		b := *v
		dst.Network.KeepProxyEnvOnShareNet = &b
	}
	dst.Filesystem.RW = unionMounts(dst.Filesystem.RW, src.Filesystem.RW)
	dst.Filesystem.RO = unionMounts(dst.Filesystem.RO, src.Filesystem.RO)
	dst.Filesystem.DevBind = unionMounts(dst.Filesystem.DevBind, src.Filesystem.DevBind)
	dst.Environment.Allow = unionStrings(dst.Environment.Allow, src.Environment.Allow)
	if src.Environment.Overwrite != nil {
		m := make(map[string]string, len(dst.Environment.Overwrite)+len(src.Environment.Overwrite))
		for k, v := range dst.Environment.Overwrite {
			m[k] = v
		}
		for k, v := range src.Environment.Overwrite {
			m[k] = v
		}
		dst.Environment.Overwrite = m
	}
	// env_file order matters (a later file wins on a key), so concatenate.
	if src.Environment.EnvFile != nil {
		dst.Environment.EnvFile = append(append(StringList{}, dst.Environment.EnvFile...), src.Environment.EnvFile...)
	}
	dst.ForwardSandboxToHost = unionInts(dst.ForwardSandboxToHost, src.ForwardSandboxToHost)
	dst.ForwardHostToSandbox = unionInts(dst.ForwardHostToSandbox, src.ForwardHostToSandbox)
	dst.Share = unionStrings(dst.Share, src.Share)
	dst.ProxyTools = unionStrings(dst.ProxyTools, src.ProxyTools)
	// MergeDBus copies into a nil base and then extends that copy.
	dst.DBus = policy.MergeDBus(dst.DBus, src.DBus)
	dst.Actions = unionStrings(dst.Actions, src.Actions)
}

// unionStrings returns a new slice holding a, then the values of b not already
// in it. It is nil only if both are.
func unionStrings(a, b []string) []string {
	if a == nil && b == nil {
		return nil
	}
	return appendUniqueString(append(make([]string, 0, len(a)+len(b)), a...), b...)
}

// unionInts is unionStrings for ports.
func unionInts(a, b []int) []int {
	if a == nil && b == nil {
		return nil
	}
	return appendUniqueInt(append(make([]int, 0, len(a)+len(b)), a...), b...)
}

// unionMounts is unionStrings for mounts.
func unionMounts(a, b []policy.Mount) []policy.Mount {
	if a == nil && b == nil {
		return nil
	}
	return appendUniqueMount(append(make([]policy.Mount, 0, len(a)+len(b)), a...), b...)
}
