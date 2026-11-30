// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"fmt"
	"path/filepath"
	"strings"
)

// MatchDenyGlob reports whether path matches a deny pattern.
//
// Single *, ?, and [...] behave as filepath.Match (match within one directory
// level — they do not cross separators). ** matches zero or more directory
// components, crossing separators:
//
//	/home/ubuntu/**         matches /home/ubuntu and any path beneath it
//	/home/**/sensitive      matches /home/sensitive, /home/a/sensitive, /home/a/b/sensitive
//	/home/*/projects/**     matches /home/alice/projects and anything beneath it
//
// Patterns are validated at load time by ValidateDenyPattern.
func MatchDenyGlob(pattern, path string) (bool, error) {
	if !strings.Contains(pattern, "**") {
		return filepath.Match(pattern, path)
	}
	return matchDoublestar(pattern, path)
}

// ValidateDenyPattern returns an error if pattern is not a valid deny pattern.
// It validates both ** usage (at most one occurrence) and the filepath.Match
// syntax of the segments around **.
func ValidateDenyPattern(pattern string) error {
	if !strings.Contains(pattern, "**") {
		if _, err := filepath.Match(pattern, ""); err != nil {
			return err
		}
		return nil
	}
	idx := strings.Index(pattern, "**")
	pre := strings.TrimRight(pattern[:idx], "/")
	post := strings.TrimLeft(pattern[idx+2:], "/")
	if strings.Contains(post, "**") {
		return fmt.Errorf("multiple ** in deny pattern is not supported")
	}
	if pre != "" {
		if _, err := filepath.Match(pre, ""); err != nil {
			return fmt.Errorf("invalid glob before **: %w", err)
		}
	}
	if post != "" {
		if _, err := filepath.Match(post, ""); err != nil {
			return fmt.Errorf("invalid glob after **: %w", err)
		}
	}
	return nil
}

// matchDoublestar handles patterns that contain exactly one **.
func matchDoublestar(pattern, path string) (bool, error) {
	idx := strings.Index(pattern, "**")
	pre := strings.TrimRight(pattern[:idx], "/")
	post := strings.TrimLeft(pattern[idx+2:], "/")

	if strings.Contains(post, "**") {
		return false, fmt.Errorf("multiple ** in deny pattern is not supported")
	}

	// The path must match the pre portion up to the ** boundary.
	if pre != "" {
		ok, err := matchesPathPrefix(pre, path)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}

	// pre/** (post is empty) matches pre itself and everything beneath it.
	if post == "" {
		return true, nil
	}

	// Determine how many components pre contributes, then extract the
	// remaining path components after that prefix.
	var remaining string
	if pre == "" {
		remaining = path
	} else {
		preDepth := strings.Count(strings.TrimLeft(pre, "/"), "/") + 1
		parts := strings.Split(strings.TrimLeft(path, "/"), "/")
		if len(parts) <= preDepth {
			remaining = ""
		} else {
			remaining = strings.Join(parts[preDepth:], "/")
		}
	}

	// ** matches zero or more intermediate components, so try matching post
	// against every suffix of remaining (including the full remaining string
	// for zero-component match).
	parts := strings.Split(remaining, "/")
	for i := range parts {
		candidate := strings.Join(parts[i:], "/")
		if ok, err := filepath.Match(post, candidate); err != nil {
			return false, err
		} else if ok {
			return true, nil
		}
	}
	return false, nil
}

// matchesPathPrefix reports whether path equals pre or begins with pre as a
// directory prefix. pre may itself contain filepath.Match glob characters.
func matchesPathPrefix(pre, path string) (bool, error) {
	preDepth := strings.Count(strings.TrimLeft(pre, "/"), "/") + 1
	pathParts := strings.Split(strings.TrimLeft(path, "/"), "/")

	if len(pathParts) < preDepth {
		return false, nil
	}

	var pathPrefix string
	if strings.HasPrefix(pre, "/") {
		pathPrefix = "/" + strings.Join(pathParts[:preDepth], "/")
	} else {
		pathPrefix = strings.Join(pathParts[:preDepth], "/")
	}

	return filepath.Match(pre, pathPrefix)
}
