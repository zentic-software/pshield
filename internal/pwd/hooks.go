// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package pwd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/zentic-software/pshield/internal/policy"
)

const (
	hooksApprovedKey   = "hooks_approved"
	actionsApprovedKey = "actions_approved"
)

// SetHookApprovals replaces the approvals of workspace root under the
// top-level hooks_approved: mapping in config.yaml, preserving comments. An
// empty list removes the workspace's entry (and the mapping once empty).
func SetHookApprovals(configDir, root string, approvals []policy.HookApproval) error {
	return setApprovals(configDir, hooksApprovedKey, root, approvals)
}

// SetActionApprovals is SetHookApprovals for the actions_approved: mapping.
func SetActionApprovals(configDir, root string, approvals []policy.HookApproval) error {
	return setApprovals(configDir, actionsApprovedKey, root, approvals)
}

func setApprovals(configDir, key, root string, approvals []policy.HookApproval) error {
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	p := filepath.Join(configDir, configFile)
	data, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read config.yaml: %w", err)
	}

	var value yaml.Node
	if err := value.Encode(approvals); err != nil {
		return fmt.Errorf("encode approvals: %w", err)
	}

	var doc yaml.Node
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("parse config.yaml: %w", err)
		}
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		if len(approvals) == 0 {
			return nil
		}
		out, err := yaml.Marshal(map[string]map[string][]policy.HookApproval{key: {root: approvals}})
		if err != nil {
			return fmt.Errorf("marshal config.yaml: %w", err)
		}
		// Comments only: yaml.v3 dropped them, so keep their text in front.
		return policy.WriteFileAtomic(p, append(policy.CommentLead(data), out...), 0o644)
	}
	top := doc.Content[0]
	if top.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: root node is not a mapping")
	}

	m := findMappingValue(top, key)
	if m == nil {
		if len(approvals) == 0 {
			return nil
		}
		m = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		top.Content = append(top.Content, scalarNode(key), m)
	}
	if m.Kind != yaml.MappingNode {
		return fmt.Errorf("config.yaml: %s is not a mapping", key)
	}

	found := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != root {
			continue
		}
		found = true
		if len(approvals) == 0 {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
		} else {
			m.Content[i+1] = &value
		}
		break
	}
	if !found {
		if len(approvals) == 0 {
			return nil
		}
		m.Content = append(m.Content, scalarNode(root), &value)
	}
	if len(m.Content) == 0 {
		for i := 0; i+1 < len(top.Content); i += 2 {
			if top.Content[i].Value == key {
				top.Content = append(top.Content[:i], top.Content[i+2:]...)
				break
			}
		}
	}
	return marshalNode(p, &doc)
}
