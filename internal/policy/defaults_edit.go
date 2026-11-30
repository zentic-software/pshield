// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultsFile = "config.yaml"

// AppendRWMount appends path to the filesystem.rw_append list in config.yaml,
// preserving any existing comments. Creates the file if absent. Idempotent.
func AppendRWMount(configDir, path string) error {
	return appendToDefaultsFilesystem(configDir, "rw_append", path)
}

// AppendROMount appends path to the filesystem.ro_append list in config.yaml,
// preserving any existing comments. Creates the file if absent. Idempotent.
func AppendROMount(configDir, path string) error {
	return appendToDefaultsFilesystem(configDir, "ro_append", path)
}

// RemoveRWMount removes path from the filesystem.rw_append list in config.yaml,
// preserving any existing comments. No-op if the path is not present.
func RemoveRWMount(configDir, path string) error {
	return removeFromDefaultsFilesystem(configDir, "rw_append", path)
}

// RemoveROMount removes path from the filesystem.ro_append list in config.yaml,
// preserving any existing comments. No-op if the path is not present.
func RemoveROMount(configDir, path string) error {
	return removeFromDefaultsFilesystem(configDir, "ro_append", path)
}

// appendToDefaultsFilesystem appends value to config.yaml filesystem.<key>,
// creating the file and any missing sections as needed.
func appendToDefaultsFilesystem(configDir, key, value string) error {
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	p := filepath.Join(configDir, defaultsFile)

	data, readErr := os.ReadFile(p)
	fileExists := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("read config.yaml: %w", readErr)
	}

	// File absent or empty — create from scratch.
	if !fileExists || len(strings.TrimSpace(string(data))) == 0 {
		cfg := &DefaultsConfig{}
		setFilesystemAppendField(cfg, key, []string{value})
		return writeDefaultsNew(p, nil, cfg)
	}

	// File exists — use yaml.Node to preserve comments.
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse config.yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		// Comments only: yaml.v3 dropped them, so keep their text in front.
		cfg := &DefaultsConfig{}
		setFilesystemAppendField(cfg, key, []string{value})
		return writeDefaultsNew(p, CommentLead(data), cfg)
	}

	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: root node is not a mapping")
	}

	// Find or create "filesystem" section.
	fsNode := findMappingValue(root, "filesystem")
	if fsNode == nil {
		// Append a new "filesystem" mapping to root.
		fsNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "filesystem"},
			fsNode,
		)
	}
	if fsNode.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: filesystem is not a mapping")
	}

	// Find or create the key sequence inside filesystem.
	seqNode := findMappingValue(fsNode, key)
	if seqNode == nil {
		seqNode = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		fsNode.Content = append(fsNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			seqNode,
		)
	}
	if seqNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("config.yaml: filesystem.%s is not a sequence", key)
	}

	// Idempotent: skip if already present.
	for _, item := range seqNode.Content {
		if item.Value == value {
			return nil
		}
	}
	seqNode.Style = 0 // block style (- item per line)
	seqNode.Content = append(seqNode.Content, defaultsScalarNode(value))
	return defaultsMarshalNode(p, &doc)
}

// removeFromDefaultsFilesystem removes value from config.yaml filesystem.<key>.
func removeFromDefaultsFilesystem(configDir, key, value string) error {
	p := filepath.Join(configDir, defaultsFile)

	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // nothing to remove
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

	fsNode := findMappingValue(root, "filesystem")
	if fsNode == nil {
		return nil // no filesystem section; nothing to remove
	}
	if fsNode.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: filesystem is not a mapping")
	}

	seqNode := findMappingValue(fsNode, key)
	if seqNode == nil {
		return nil // key absent; nothing to remove
	}
	if seqNode.Kind != yaml.SequenceNode {
		return fmt.Errorf("config.yaml: filesystem.%s is not a sequence", key)
	}

	var kept []*yaml.Node
	found := false
	for _, item := range seqNode.Content {
		if item.Value == value {
			found = true
			continue
		}
		kept = append(kept, item)
	}
	if !found {
		return nil // idempotent
	}
	seqNode.Content = kept
	return defaultsMarshalNode(p, &doc)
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

func setFilesystemAppendField(cfg *DefaultsConfig, key string, values []string) {
	switch key {
	case "rw_append":
		cfg.Filesystem.RWAppend = values
	case "ro_append":
		cfg.Filesystem.ROAppend = values
	}
}

func defaultsScalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func defaultsMarshalNode(p string, doc *yaml.Node) error {
	out, err := yaml.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal config.yaml: %w", err)
	}
	return WriteFileAtomic(p, out, 0o644)
}

// writeDefaultsNew writes cfg as a new config.yaml, after lead (the text of a
// comments-only file being replaced, or nil).
func writeDefaultsNew(p string, lead []byte, cfg *DefaultsConfig) error {
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config.yaml: %w", err)
	}
	return WriteFileAtomic(p, append(lead, out...), 0o644)
}
