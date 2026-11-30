// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"strings"
	"testing"
	"time"
)

// {{ env "NAME" }} reads the host value at launch; an unset name fails the
// launch instead of rendering "" (which would turn $X/dir into /dir).
func TestEvaluateEnvOverwrites_Env(t *testing.T) {
	t.Setenv("PSHIELD_T_RUNTIME", "/run/user/4242")
	t.Setenv("PSHIELD_T_EMPTY", "")
	cfg := &Config{Environment: EnvironmentConfig{Overwrite: map[string]string{
		"AGENT_DIR": `{{ env "PSHIELD_T_RUNTIME" }}/agent/state`,
		"EMPTY":     `[{{ env "PSHIELD_T_EMPTY" }}]`,
		"LITERAL":   `$PSHIELD_T_RUNTIME/x`,
	}}}
	got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"AGENT_DIR": "/run/user/4242/agent/state",
		"EMPTY":     "[]",
		"LITERAL":   "$PSHIELD_T_RUNTIME/x", // never $VAR-expanded
	} {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}

	cfg.Environment.Overwrite = map[string]string{"X": `{{ env "PSHIELD_T_UNSET_42" }}/x`}
	if _, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()}); err == nil || !strings.Contains(err.Error(), "PSHIELD_T_UNSET_42 is not set") {
		t.Errorf("unset variable: err = %v, want 'is not set'", err)
	}
}

// An overwrite can name the proxy, for tools that read it only from their
// own variable (MAVEN_OPTS). Without the bridge such a variable is left out,
// not set to a dead address; the rest still render.
func TestEvaluateEnvOverwrites_Proxy(t *testing.T) {
	cfg := &Config{Environment: EnvironmentConfig{Overwrite: map[string]string{
		"MAVEN_OPTS": "-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={{ proxy_port }}",
		"ALL":        "{{ socks_url }}",
		"PLAIN":      "1",
	}}}
	if err := ValidateOverwriteTemplate(cfg.Environment.Overwrite["MAVEN_OPTS"]); err != nil {
		t.Fatalf("ValidateOverwriteTemplate: %v", err)
	}
	if err := ValidateTemplate("{{ proxy_port }}"); err == nil {
		t.Error("ValidateTemplate (forced_append) accepted proxy_port")
	}

	got, skipped, err := cfg.EvaluateEnvOverwrites(ContentParams{Proxy: true, ProxyPort: "3128", Now: time.Now()})
	if err != nil || len(skipped) != 0 {
		t.Fatalf("with proxy: skipped %v, err %v", skipped, err)
	}
	if want := "-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=3128"; got["MAVEN_OPTS"] != want {
		t.Errorf("MAVEN_OPTS = %q, want %q", got["MAVEN_OPTS"], want)
	}
	if got["ALL"] != "socks5h://127.0.0.1:3128" {
		t.Errorf("ALL = %q", got["ALL"])
	}

	got, skipped, err = cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(skipped, ",") != "ALL,MAVEN_OPTS" {
		t.Errorf("without proxy: skipped = %v, want [ALL MAVEN_OPTS]", skipped)
	}
	if _, ok := got["MAVEN_OPTS"]; ok || got["PLAIN"] != "1" {
		t.Errorf("without proxy: got %v, want only PLAIN", got)
	}
}

func TestEvaluateForcedArgs_Env(t *testing.T) {
	t.Setenv("PSHIELD_T_PREFIX", "/opt/tools")
	cfg := &Config{Args: ArgsConfig{ForcedAppend: []ForcedAppendRule{
		{Append: []string{`--prefix={{ env "PSHIELD_T_PREFIX" }}`}},
	}}}
	got, err := cfg.EvaluateForcedArgs([]string{"install"}, time.Now())
	if err != nil || len(got) != 1 || got[0] != "--prefix=/opt/tools" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestRenderContent_Env(t *testing.T) {
	t.Setenv("PSHIELD_T_USER", "alice")
	got, err := RenderContent(`User {{ env "PSHIELD_T_USER" }}`, ContentParams{})
	if err != nil || got != "User alice" {
		t.Errorf("got %q, %v", got, err)
	}
}

// Templates are checked at load time: a misspelled function fails the load,
// env with a literal name parses.
func TestLoad_ValidatesEnvTemplates(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "good.yaml", "environment:\n  overwrite:\n    D: '{{ env \"XDG_RUNTIME_DIR\" }}/d'\nargs:\n  forced_append:\n    - append: ['--p={{ env \"HOME\" }}']\n")
	if _, err := Load(dir, "good"); err != nil {
		t.Errorf("env templates rejected: %v", err)
	}
	writeYAML(t, dir, "bad.yaml", "environment:\n  overwrite:\n    D: '{{ envv \"HOME\" }}'\n")
	if _, err := Load(dir, "bad"); err == nil {
		t.Error("unknown template function accepted")
	}
}

// LiteralTemplate renders its input unchanged, whatever it contains.
func TestLiteralTemplate(t *testing.T) {
	for _, v := range []string{
		"", "plain", `{{ env "HOME" }}`, "}}", "{{", `"quoted"`, `back\slash`, "multi\nline\ttab",
		"$2y$10$N9qo8uLOickgx2ZMRZoMye", "$HOME/x", "ünïcödé", "\xff\xfe invalid utf-8", "`backtick`",
	} {
		cfg := &Config{Environment: EnvironmentConfig{Overwrite: map[string]string{"V": LiteralTemplate(v)}}}
		got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
		if err != nil || got["V"] != v {
			t.Errorf("LiteralTemplate(%q) rendered %q, %v", v, got["V"], err)
		}
	}
}

func TestShellVarRef(t *testing.T) {
	for in, want := range map[string]string{
		"$XDG_RUNTIME_DIR/agent": "XDG_RUNTIME_DIR",
		"${XDG_RUNTIME_DIR}/x":   "XDG_RUNTIME_DIR",
		"$HOME":                  "HOME",
		"${HOME}":                "HOME",
		"$HOME/bin:/usr/bin":     "HOME",
		"$PATH:/extra":           "PATH",
		"--prefix=$HOME/.local":  "HOME",
		"--dir=${CACHE}":         "CACHE",
		// Literal "$" uses that must stay quiet.
		`\u@sandbox:$PWD\$ `:              "",
		"$2y$10$N9qo8uLOickgx2ZMRZoMye":   "",
		`{"$schema": "https://x/s.json"}`: "",
		`sh -c "difft $2 $5"`:             "",
		"ssh -i $HOME/.ssh/deploy_key":    "",
		"price$5":                         "",
		"^v[0-9]+$":                       "",
		"$HOMEDIR_SUFFIX-x":               "",
		`{{ env "HOME" }}/x`:              "",
		`{{ "$" }}HOME/x`:                 "", // the escape for an intended literal
		"plain":                           "",
		"":                                "",
		"$":                               "",
		"${unterminated/x":                "",
		"pa$$word":                        "",
		"$(git branch --show-current) $ ": "",
	} {
		if got := ShellVarRef(in); got != want {
			t.Errorf("ShellVarRef(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellVarWarnings(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{Overwrite: map[string]string{
			"B_DIR": "$XDG_RUNTIME_DIR/b",
			"A_OK":  `{{ env "XDG_RUNTIME_DIR" }}/a`,
			"PS1":   `\u:$PWD\$ `,
		}},
		Args: ArgsConfig{ForcedAppend: []ForcedAppendRule{{Append: []string{"--prefix=$HOME/.local", "--ok"}}}},
	}
	got := cfg.ShellVarWarnings()
	if len(got) != 2 ||
		!strings.Contains(got[0], "environment.overwrite.B_DIR") || !strings.Contains(got[0], `{{ env "XDG_RUNTIME_DIR" }}`) ||
		!strings.Contains(got[1], "args.forced_append[0]") || !strings.Contains(got[1], `{{ env "HOME" }}`) {
		t.Errorf("warnings = %q", got)
	}
}
