// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestCommandPattern_Match(t *testing.T) {
	cases := []struct {
		pattern string
		argv    []string
		want    bool
	}{
		// Exact by default.
		{"make www-preview", []string{"make", "www-preview"}, true},
		{"make www-preview", []string{"make", "www-preview", "deploy"}, false},
		{"make www-preview", []string{"make"}, false},
		{"make www-preview", []string{"npm", "www-preview"}, false},
		{"make", []string{"make"}, true},
		{"make", []string{"make", "all"}, false},
		{"  make   www-preview  ", []string{"make", "www-preview"}, true},
		// ** as a trailing word: zero or more extra args.
		{"make www-preview **", []string{"make", "www-preview"}, true},
		{"make www-preview **", []string{"make", "www-preview", "PORT=4000", "-j8"}, true},
		{"make **", []string{"make"}, true},
		// ** in the middle: flags before the target.
		{"make ** www-preview", []string{"make", "-j8", "www-preview"}, true},
		{"make ** www-preview", []string{"make", "www-preview"}, true},
		{"make ** www-preview", []string{"make", "www-preview", "x"}, false},
		{"npm ** run dev", []string{"npm", "--silent", "run", "dev"}, true},
		{"npm run ** dev", []string{"npm", "dev"}, false},
		// Word globs match one whole argument, "/" included.
		{"make www-*", []string{"make", "www-preview"}, true},
		{"make www-*", []string{"make", "www-preview", "x"}, false},
		{"make *", []string{"make", "build/out"}, true},
		{"make ?", []string{"make", "/"}, true},
		{"make *", []string{"make", "two words"}, true},
		{"make *", []string{"make"}, false},
		{"make www-[ps]*", []string{"make", "www-preview"}, true},
		{"make www-[!ps]*", []string{"make", "www-preview"}, false},
		{"make [a-c]", []string{"make", "b"}, true},
		{"make [a-c]", []string{"make", "d"}, false},
		{"make []]", []string{"make", "]"}, true},
		{"make [.]", []string{"make", "x"}, false},
		// \ escapes a metacharacter; regexp metacharacters are literal.
		{`make a\*`, []string{"make", "a*"}, true},
		{`make a\*`, []string{"make", "ab"}, false},
		{"make a.b", []string{"make", "axb"}, false},
		{"make (x)+", []string{"make", "(x)+"}, true},
		// The tool word is a glob too.
		{"py* run", []string{"python3", "run"}, true},
	}
	for _, c := range cases {
		p, err := compileCommandPattern(c.pattern)
		if err != nil {
			t.Fatalf("compile %q: %v", c.pattern, err)
		}
		if got := p.match(c.argv); got != c.want {
			t.Errorf("%q vs %q = %v, want %v", c.pattern, c.argv, got, c.want)
		}
	}
}

func TestCommandPattern_Invalid(t *testing.T) {
	for _, pattern := range []string{
		"",
		"   ",
		"** make",
		"make ** x **",
		"make www-**",
		"make [abc",
		`make a\`,
	} {
		if _, err := compileCommandPattern(pattern); err == nil {
			t.Errorf("compile %q: expected error", pattern)
		}
	}
}

func TestLoadConfig_Commands(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  forward_sandbox_to_host: [3000]
commands:
  - match: "make www-preview"
    append:
      forward_sandbox_to_host: [4000]
  - match:
      - "npm run dev **"
      - "make dev"
    overwrite:
      network:
        allow: ["tcp://only.example.com:[80,443]"]
`)
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Commands) != 2 {
		t.Fatalf("commands = %d, want 2", len(cfg.Commands))
	}
	if !reflect.DeepEqual([]string(cfg.Commands[0].Match), []string{"make www-preview"}) {
		t.Errorf("commands[0].match = %v", cfg.Commands[0].Match)
	}
	if !reflect.DeepEqual([]string(cfg.Commands[1].Match), []string{"npm run dev **", "make dev"}) {
		t.Errorf("commands[1].match = %v", cfg.Commands[1].Match)
	}
	if got := cfg.Commands[0].Append.ForwardSandboxToHost; !reflect.DeepEqual(got, []int{4000}) {
		t.Errorf("commands[0].append.forward_sandbox_to_host = %v", got)
	}
	if got := cfg.Commands[1].Overwrite.Network.Allow; !reflect.DeepEqual(got, []string{"tcp://only.example.com:[80,443]"}) {
		t.Errorf("commands[1].overwrite.network.allow = %v", got)
	}
}

func TestLoadConfig_CommandsRejected(t *testing.T) {
	cases := []struct {
		name, yaml, wantErr string
	}{
		{"missing match", `commands:
  - append:
      forward_sandbox_to_host: [4000]
`, "commands[0].match is required"},
		{"empty match list", `commands:
  - match: []
`, "commands[0].match is required"},
		{"bad pattern", `commands:
  - match: "make **x"
`, "commands[0].match"},
		{"unknown rule key", `commands:
  - match: make
    replace:
      share: [pid]
`, "replace"},
		{"nested commands", `commands:
  - match: make
    commands: []
`, "commands"},
		{"privileged port", `commands:
  - match: make
    append:
      forward_sandbox_to_host: [80]
`, "commands[0].append.forward_sandbox_to_host"},
		{"udp entry without a port", `commands:
  - match: make
    append:
      network:
        allow: ["udp://only.example.com"]
`, "commands[0].append.network.allow[0]"},
		{"conflict", `commands:
  - match: make
  - match: npm
    append:
      share: [pid]
    overwrite:
      share: [ipc]
`, "commands[1]: share appears in both"},
		{"bare * env allow", `commands:
  - match: make
    append:
      environment:
        allow: ["*"]
`, "commands[0].append.environment.allow"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeWSConfig(t, dir, c.yaml)
			_, err := LoadConfig(dir)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("error %q does not mention %q", err, c.wantErr)
			}
		})
	}
}

// A command rule's section may conflict with the top-level one: it is a
// separate layer, applied afterwards.
func TestLoadConfig_CommandsLayerOverTopLevel(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  forward_sandbox_to_host: [3000]
commands:
  - match: make
    overwrite:
      forward_sandbox_to_host: [4000]
`)
	if _, err := LoadConfig(dir); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func TestMatchRule_FirstMatchWins(t *testing.T) {
	cfg := &Config{Commands: []CommandRule{
		{Match: StringList{"npm **"}, Append: Section{ForwardSandboxToHost: []int{3000}}},
		{Match: StringList{"make dev", "make www-preview **"}, Append: Section{ForwardSandboxToHost: []int{4000}}},
		{Match: StringList{"make **"}, Append: Section{ForwardSandboxToHost: []int{5000}}},
	}}
	cases := []struct {
		tool        string
		args        []string
		wantPattern string
		wantPort    int
	}{
		{"make", []string{"www-preview"}, "make www-preview **", 4000},
		{"make", []string{"dev"}, "make dev", 4000},
		{"make", []string{"test"}, "make **", 5000},
		{"npm", nil, "npm **", 3000},
		{"pip", []string{"install"}, "", 0},
	}
	for _, c := range cases {
		rule, pattern := cfg.MatchRule(c.tool, c.args)
		if pattern != c.wantPattern {
			t.Errorf("%s %v: pattern = %q, want %q", c.tool, c.args, pattern, c.wantPattern)
		}
		if c.wantPattern == "" {
			if rule != nil {
				t.Errorf("%s %v: expected no rule", c.tool, c.args)
			}
			continue
		}
		if rule == nil || !reflect.DeepEqual(rule.Append.ForwardSandboxToHost, []int{c.wantPort}) {
			t.Errorf("%s %v: rule = %+v", c.tool, c.args, rule)
		}
	}
}

// The launcher applies the workspace-wide sections, then the matched rule:
// a rule's overwrite replaces the list as it stands after the top level.
func TestMatchRule_LayeredApply(t *testing.T) {
	ws := &Config{
		Append: Section{
			Network:              NetworkOverride{Allow: []string{"ws.example.com"}},
			ForwardSandboxToHost: []int{3000},
		},
		Commands: []CommandRule{{
			Match:     StringList{"make www-preview"},
			Append:    Section{ForwardSandboxToHost: []int{4000}},
			Overwrite: Section{Network: NetworkOverride{Allow: []string{"only.example.com"}}},
		}},
	}
	cfg := &policy.Config{Network: policy.NetworkConfig{Allow: []string{"profile.example.com"}}}
	ws.Apply(cfg)
	rule, _ := ws.MatchRule("make", []string{"www-preview"})
	rule.Overrides().Apply(cfg)
	if !reflect.DeepEqual(cfg.ForwardSandboxToHost, []int{3000, 4000}) {
		t.Errorf("forward_sandbox_to_host = %v", cfg.ForwardSandboxToHost)
	}
	if !reflect.DeepEqual(cfg.Network.Allow, []string{"only.example.com"}) {
		t.Errorf("network.allow = %v", cfg.Network.Allow)
	}
}

func TestCommands_ProjectRootAndPshieldGuard(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{Commands: []CommandRule{{
		Match:  StringList{"make"},
		Append: Section{Filesystem: FilesystemOverride{RW: policy.Mounts("{project_root}/../cache")}},
	}}}
	cfg.ResolveProjectRoot(root)
	if got := cfg.Commands[0].Append.Filesystem.RW[0].Host; got != root+"/../cache" {
		t.Errorf("resolved host = %q", got)
	}

	bad := &Config{Commands: []CommandRule{{
		Match:     StringList{"make"},
		Overwrite: Section{Filesystem: FilesystemOverride{RO: policy.Mounts("{project_root}/.pshield")}},
	}}}
	err := bad.CheckFilesystemMounts(root, func(s string) string { return s })
	if err == nil || !strings.Contains(err.Error(), "commands[0].overwrite.filesystem.ro") {
		t.Errorf("CheckFilesystemMounts = %v, want commands[0] .pshield rejection", err)
	}
}
