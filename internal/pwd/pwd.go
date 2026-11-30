// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package pwd loads and evaluates the site-wide $PWD allow/deny policy from
// /etc/pshield/config.yaml (or a test-supplied configDir), under the top-level
// "pwd:" key. It also manages the top-level "workspaces:", "hooks_approved:",
// and "actions_approved:" sections.
//
// These sections are written by "pshield pwd allow|deny", "pshield workspace
// add|remove|prune", and "pshield workspace hooks|actions allow", which
// preserve the file's comments on every write. Prefer the commands to a hand
// edit: an approval records hashes that only they compute.
package pwd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

const configFile = "config.yaml"

// Config holds the allow and deny lists from config.yaml's pwd: section.
//
// Deny uses filepath.Match glob semantics against $PWD. A plain path like
// "/home/user" matches only that exact directory. Glob patterns are supported:
// "/home/*/untrusted" matches "/home/alice/untrusted" and "/home/bob/untrusted"
// but NOT "/home/alice/work/untrusted" (glob does not cross directory separators).
// Deny wins unconditionally, even if the directory is also in allow.
//
// Allow uses subpath semantics: $PWD must equal or be a subdirectory of an
// allow entry.
type Config struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// Load reads the pwd: section from config.yaml in configDir. A missing file
// or missing pwd: section is not an error — returns an empty Config, which
// means no $PWD is allowed.
// Returns an error if any deny entry is not a valid filepath.Match pattern.
func Load(configDir string) (*Config, error) {
	p := filepath.Join(configDir, configFile)
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("load config.yaml: %w", err)
	}

	var top struct {
		Pwd Config `yaml:"pwd"`
	}
	if err := yaml.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parse config.yaml: %w", err)
	}
	for _, pattern := range top.Pwd.Deny {
		if err := policy.ValidateDenyPattern(expandPath(pattern)); err != nil {
			return nil, fmt.Errorf("config.yaml pwd.deny: invalid pattern %q: %w", pattern, err)
		}
	}
	return &top.Pwd, nil
}

// Check validates dir against cfg.
//
// Evaluation order:
//  1. deny (filepath.Match glob) — wins unconditionally, even if dir is also in allow.
//  2. allow (subpath match) — dir must equal or be under an allow entry.
//  3. Neither matched → denied.
func Check(cfg *Config, dir string) error {
	for _, raw := range cfg.Deny {
		pattern := expandPath(raw)
		if matched, _ := policy.MatchDenyGlob(pattern, dir); matched {
			return fmt.Errorf(
				"$PWD %q is denied by pwd.deny pattern %q; "+
					"remove the deny entry to allow it",
				dir, pattern,
			)
		}
	}
	for _, raw := range cfg.Allow {
		expanded := expandPath(raw)
		if dir == expanded || strings.HasPrefix(dir, expanded+string(filepath.Separator)) {
			return nil
		}
	}
	if len(cfg.Allow) == 0 {
		return fmt.Errorf(
			"$PWD is not allowed: config.yaml pwd has no allow entries\n" +
				"  run: sudo pshield pwd allow",
		)
	}
	return fmt.Errorf(
		"$PWD %q is not under any allowed path\n"+
			"  run: sudo pshield pwd allow",
		dir,
	)
}

// AddAllow appends dir to the pwd.allow list in configDir/config.yaml,
// preserving any existing comments. Creates the file if absent. Idempotent.
func AddAllow(configDir, dir string) error {
	return appendToPwdList(configDir, "allow", dir)
}

// AddDeny appends dir to the pwd.deny list in configDir/config.yaml,
// preserving any existing comments. Creates the file if absent. Idempotent.
// Refuses if the deny pattern would cover a registered workspace root — run
// "pshield workspace remove" first.
func AddDeny(configDir, dir string) error {
	roots, err := LoadWorkspaceRoots(configDir)
	if err != nil {
		return err
	}
	expanded := expandPath(dir)
	for _, root := range roots {
		if matched, _ := policy.MatchDenyGlob(expanded, root); matched {
			return fmt.Errorf(
				"deny pattern %q would cover registered workspace %q; "+
					"run: sudo pshield workspace remove %s",
				dir, root, root,
			)
		}
	}
	return appendToPwdList(configDir, "deny", dir)
}

// appendToPwdList appends value to the pwd.<key> sequence in config.yaml.
// Uses yaml.Node to round-trip the file, preserving all comments.
func appendToPwdList(configDir, key, value string) error {
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	p := filepath.Join(configDir, configFile)

	data, readErr := os.ReadFile(p)
	fileExists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("read config.yaml: %w", readErr)
	}

	// File absent or empty — create from scratch.
	if !fileExists || len(strings.TrimSpace(string(data))) == 0 {
		return writeNewPwd(p, key, value, nil)
	}

	// File exists — use yaml.Node to preserve comments.
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config.yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		// Comments only: yaml.v3 dropped them, so keep their text in front.
		return writeNewPwd(p, key, value, policy.CommentLead(data))
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: root node is not a mapping")
	}

	// Find or create "pwd" section.
	pwdNode := findMappingValue(root, "pwd")
	if pwdNode == nil {
		pwdNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "pwd"},
			pwdNode,
		)
	}
	if pwdNode.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: pwd is not a mapping")
	}

	// Find or create the key sequence inside pwd.
	seqNode := findMappingValue(pwdNode, key)
	if seqNode == nil {
		seqNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		pwdNode.Content = append(pwdNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			seqNode,
		)
	}
	if seqNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("config.yaml: pwd.%s is not a sequence", key)
	}

	// Idempotent: skip if already present.
	for _, item := range seqNode.Content {
		if item.Value == value {
			return nil
		}
	}
	seqNode.Style = 0 // block style (- item per line)
	seqNode.Content = append(seqNode.Content, scalarNode(value))
	return marshalNode(p, &doc)
}

// LoadWorkspaceRoots returns the top-level workspaces: list from config.yaml.
// Missing file or missing key returns an empty slice, not an error.
func LoadWorkspaceRoots(configDir string) ([]string, error) {
	p := filepath.Join(configDir, configFile)
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("load config.yaml: %w", err)
	}
	var top struct {
		Workspaces []string `yaml:"workspaces"`
	}
	if err := yaml.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parse config.yaml: %w", err)
	}
	return top.Workspaces, nil
}

// AddWorkspaceRoot appends path to the top-level workspaces: sequence in
// config.yaml, preserving comments. Idempotent on exact match. Caller is
// responsible for ancestor/descendant and pwd-allow validation.
func AddWorkspaceRoot(configDir, path string) error {
	return appendToTopLevelSeq(configDir, "workspaces", path)
}

// RemoveWorkspaceRoot removes path from the top-level workspaces: sequence.
// No-op if path is absent.
func RemoveWorkspaceRoot(configDir, path string) error {
	return removeFromTopLevelSeq(configDir, "workspaces", path)
}

// appendToTopLevelSeq appends value to a top-level sequence key in config.yaml.
func appendToTopLevelSeq(configDir, key, value string) error {
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	p := filepath.Join(configDir, configFile)

	data, readErr := os.ReadFile(p)
	fileExists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("read config.yaml: %w", readErr)
	}

	if !fileExists || len(strings.TrimSpace(string(data))) == 0 {
		out, err := yaml.Marshal(map[string][]string{key: {value}})
		if err != nil {
			return fmt.Errorf("marshal config.yaml: %w", err)
		}
		return policy.WriteFileAtomic(p, out, 0o644)
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config.yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		out, err := yaml.Marshal(map[string][]string{key: {value}})
		if err != nil {
			return fmt.Errorf("marshal config.yaml: %w", err)
		}
		// Comments only: yaml.v3 dropped them, so keep their text in front.
		return policy.WriteFileAtomic(p, append(policy.CommentLead(data), out...), 0o644)
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: root node is not a mapping")
	}

	seqNode := findMappingValue(root, key)
	if seqNode == nil {
		seqNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			seqNode,
		)
	}
	if seqNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("config.yaml: %s is not a sequence", key)
	}
	for _, item := range seqNode.Content {
		if item.Value == value {
			return nil
		}
	}
	seqNode.Style = 0
	seqNode.Content = append(seqNode.Content, scalarNode(value))
	return marshalNode(p, &doc)
}

// removeFromTopLevelSeq removes value from a top-level sequence key in config.yaml.
func removeFromTopLevelSeq(configDir, key, value string) error {
	p := filepath.Join(configDir, configFile)
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read config.yaml: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config.yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: root node is not a mapping")
	}
	seqNode := findMappingValue(root, key)
	if seqNode == nil || seqNode.Kind != yaml.SequenceNode {
		return nil
	}
	filtered := seqNode.Content[:0]
	removed := false
	for _, item := range seqNode.Content {
		if item.Value == value {
			removed = true
			continue
		}
		filtered = append(filtered, item)
	}
	if !removed {
		return nil
	}
	seqNode.Content = filtered
	return marshalNode(p, &doc)
}

// findMappingValue returns the value node for key in a MappingNode, or nil.
func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func marshalNode(p string, doc *yaml.Node) error {
	out, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal config.yaml: %w", err)
	}
	return policy.WriteFileAtomic(p, out, 0o644)
}

// writeNewPwd writes a config.yaml holding just the one pwd entry, after lead
// (the text of a comments-only file being replaced, or nil).
func writeNewPwd(p, key, value string, lead []byte) error {
	cfg := &struct {
		Pwd Config `yaml:"pwd"`
	}{}
	switch key {
	case "allow":
		cfg.Pwd.Allow = []string{value}
	case "deny":
		cfg.Pwd.Deny = []string{value}
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config.yaml: %w", err)
	}
	return policy.WriteFileAtomic(p, append(lead, out...), 0o644)
}

func expandPath(p string) string {
	p = os.ExpandEnv(p)
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, p[2:])
		}
	}
	return p
}
