// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"testing"
)

func TestMatchDenyGlob_ExactPath(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/home", "/home", true},
		{"/home", "/home/alice", false},
		{"/tmp", "/tmp", true},
		{"/tmp", "/var/tmp", false},
	}
	for _, c := range cases {
		got, err := MatchDenyGlob(c.pattern, c.path)
		if err != nil {
			t.Errorf("MatchDenyGlob(%q, %q) error: %v", c.pattern, c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("MatchDenyGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchDenyGlob_SingleStarGlob(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/home/*/untrusted", "/home/alice/untrusted", true},
		{"/home/*/untrusted", "/home/bob/untrusted", true},
		// * does not cross separators
		{"/home/*/untrusted", "/home/alice/work/untrusted", false},
		{"/home/*", "/home/alice", true},
		{"/home/*", "/home/alice/file", false},
	}
	for _, c := range cases {
		got, err := MatchDenyGlob(c.pattern, c.path)
		if err != nil {
			t.Errorf("MatchDenyGlob(%q, %q) error: %v", c.pattern, c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("MatchDenyGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchDenyGlob_DoubleStarTrailing(t *testing.T) {
	// /home/ubuntu/** matches /home/ubuntu and everything beneath it.
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/home/ubuntu/**", "/home/ubuntu", true},
		{"/home/ubuntu/**", "/home/ubuntu/projects", true},
		{"/home/ubuntu/**", "/home/ubuntu/a/b/c", true},
		{"/home/ubuntu/**", "/home/alice", false},
		{"/home/ubuntu/**", "/home/alice/ubuntu", false},
	}
	for _, c := range cases {
		got, err := MatchDenyGlob(c.pattern, c.path)
		if err != nil {
			t.Errorf("MatchDenyGlob(%q, %q) error: %v", c.pattern, c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("MatchDenyGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchDenyGlob_DoubleStarMiddle(t *testing.T) {
	// /home/**/sensitive matches /home/sensitive, /home/a/sensitive, /home/a/b/sensitive.
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/home/**/sensitive", "/home/sensitive", true},
		{"/home/**/sensitive", "/home/a/sensitive", true},
		{"/home/**/sensitive", "/home/a/b/sensitive", true},
		{"/home/**/sensitive", "/home/a/b/c/sensitive", true},
		{"/home/**/sensitive", "/home/a/other", false},
		{"/home/**/sensitive", "/other/sensitive", false},
	}
	for _, c := range cases {
		got, err := MatchDenyGlob(c.pattern, c.path)
		if err != nil {
			t.Errorf("MatchDenyGlob(%q, %q) error: %v", c.pattern, c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("MatchDenyGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchDenyGlob_DoubleStarWithGlobPost(t *testing.T) {
	// /home/*/projects/** — pre contains a glob, post is trailing **.
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/home/*/projects/**", "/home/alice/projects", true},
		{"/home/*/projects/**", "/home/alice/projects/foo", true},
		{"/home/*/projects/**", "/home/alice/projects/foo/bar", true},
		{"/home/*/projects/**", "/home/alice/other", false},
	}
	for _, c := range cases {
		got, err := MatchDenyGlob(c.pattern, c.path)
		if err != nil {
			t.Errorf("MatchDenyGlob(%q, %q) error: %v", c.pattern, c.path, err)
			continue
		}
		if got != c.want {
			t.Errorf("MatchDenyGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestMatchDenyGlob_MultipleDoubleStarError(t *testing.T) {
	_, err := MatchDenyGlob("/**/**", "/foo/bar")
	if err == nil {
		t.Error("expected error for multiple ** in pattern")
	}
}

func TestValidateDenyPattern_Valid(t *testing.T) {
	patterns := []string{
		"/home",
		"/home/*",
		"/home/*/untrusted",
		"/home/ubuntu/**",
		"/home/**/sensitive",
		"/**",
		"**",
	}
	for _, p := range patterns {
		if err := ValidateDenyPattern(p); err != nil {
			t.Errorf("ValidateDenyPattern(%q) unexpected error: %v", p, err)
		}
	}
}

func TestValidateDenyPattern_Invalid(t *testing.T) {
	cases := []struct {
		pattern string
	}{
		{"/**/**"},
		{"/home/**/a/**/b"},
		{"[invalid"},
	}
	for _, c := range cases {
		if err := ValidateDenyPattern(c.pattern); err == nil {
			t.Errorf("ValidateDenyPattern(%q) expected error, got nil", c.pattern)
		}
	}
}
