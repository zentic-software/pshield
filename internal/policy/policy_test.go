// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeYAML(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDefaults_ReadsProxyAndNoProxy(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
proxy:
  socks5_proxy: "socks5://proxy.corp:1080"
  no_proxy: "localhost,127.0.0.1,10.0.0.0/8"
`)
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Proxy.Socks5Proxy != "socks5://proxy.corp:1080" {
		t.Errorf("socks5_proxy = %q, want %q", d.Proxy.Socks5Proxy, "socks5://proxy.corp:1080")
	}
	if d.Proxy.NoProxy != "localhost,127.0.0.1,10.0.0.0/8" {
		t.Errorf("no_proxy = %q, want %q", d.Proxy.NoProxy, "localhost,127.0.0.1,10.0.0.0/8")
	}
}

func TestLoadDefaults_ReadsHTTPProxy(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
proxy:
  http_proxy: "http://proxy.corp:3128"
`)
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Proxy.HTTPProxy != "http://proxy.corp:3128" {
		t.Errorf("http_proxy = %q, want %q", d.Proxy.HTTPProxy, "http://proxy.corp:3128")
	}
	if d.Proxy.Socks5Proxy != "" {
		t.Errorf("socks5_proxy = %q, want empty", d.Proxy.Socks5Proxy)
	}
}

func TestLoadDefaults_BothProxies_IsError(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
proxy:
  socks5_proxy: "socks5://proxy.corp:1080"
  http_proxy: "http://proxy.corp:3128"
`)
	if _, err := LoadDefaults(dir); err == nil {
		t.Fatal("expected error when both socks5_proxy and http_proxy are set")
	}
}

func TestLoadDefaults_MissingFile_ReturnsEmpty(t *testing.T) {
	dir := t.TempDir()
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.Proxy.Socks5Proxy != "" || d.Proxy.NoProxy != "" {
		t.Errorf("expected empty defaults for missing file, got socks5_proxy=%q no_proxy=%q", d.Proxy.Socks5Proxy, d.Proxy.NoProxy)
	}
}

func TestLoadDefaults_FilesystemAppend(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
filesystem:
  rw_append:
    - "/tmp/shared-rw"
    - "$HOME/.cache/corp"
  ro_append:
    - "/etc/pki/ca-trust"
`)
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.RWAppend) != 2 || d.Filesystem.RWAppend[0] != "/tmp/shared-rw" || d.Filesystem.RWAppend[1] != "$HOME/.cache/corp" {
		t.Errorf("rw_append = %v, want [\"/tmp/shared-rw\", \"$HOME/.cache/corp\"]", d.Filesystem.RWAppend)
	}
	if len(d.Filesystem.ROAppend) != 1 || d.Filesystem.ROAppend[0] != "/etc/pki/ca-trust" {
		t.Errorf("ro_append = %v, want [\"/etc/pki/ca-trust\"]", d.Filesystem.ROAppend)
	}
}

func TestLoadDefaults_FilesystemAppend_MissingSection_ReturnsEmpty(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "config.yaml", `
proxy:
  socks5_proxy: ""
`)
	d, err := LoadDefaults(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Filesystem.RWAppend) != 0 || len(d.Filesystem.ROAppend) != 0 {
		t.Errorf("expected empty filesystem append, got rw_append=%v ro_append=%v", d.Filesystem.RWAppend, d.Filesystem.ROAppend)
	}
}

func TestLoad_SelfContained(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "npm.yaml", `
network:
  allow:
    - "tcp://*.npmjs.org:443"
environment:
  allow:
    - PATH
    - NODE_*
`)
	cfg, err := Load(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "registry.npmjs.org") {
		t.Error("expected registry.npmjs.org to be allowed")
	}
	if cfg.CheckNet(ProtoTCP, "registry.npmjs.org", 80).Allowed {
		t.Error("expected port 80 to be blocked (entry names 443 only)")
	}
	if !cfg.IsEnvAllowed("NODE_ENV") {
		t.Error("expected NODE_ENV to be allowed by NODE_* glob")
	}
	if cfg.IsEnvAllowed("AWS_SECRET_KEY") {
		t.Error("expected AWS_SECRET_KEY to be blocked (not in allow)")
	}
}

func TestLoad_MissingToolFile_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(dir, "nonexistent")
	if err == nil {
		t.Fatal("expected error for missing tool config")
	}
}

func TestLoad_InvalidToolName(t *testing.T) {
	dir := t.TempDir()
	cases := []string{"../etc/passwd", "foo/bar", "foo\x00bar", ""}
	for _, name := range cases {
		_, err := Load(dir, name)
		if err == nil {
			t.Errorf("expected error for tool name %q", name)
		}
	}
}

// allows reports whether cfg permits tcp://host:443, the port every
// include/load test below uses.
func allows(cfg *Config, host string) bool {
	return cfg.CheckNet(ProtoTCP, host, 443).Allowed
}

// --- Environment: IsEnvAllowed ---

func TestIsEnvAllowed_ExactNames(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{
			Allow: []string{"PATH", "HOME", "NODE_ENV"},
		},
	}
	for _, v := range []string{"PATH", "HOME", "NODE_ENV"} {
		if !cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be allowed", v)
		}
	}
	for _, v := range []string{"GITHUB_TOKEN", "AWS_ACCESS_KEY_ID", "SOME_VAR"} {
		if cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be blocked (not in allow)", v)
		}
	}
}

func TestIsEnvAllowed_GlobPattern(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{
			Allow: []string{"PATH", "NODE_*", "NPM_CONFIG_*"},
		},
	}
	allowed := []string{"PATH", "NODE_ENV", "NODE_OPTIONS", "NPM_CONFIG_REGISTRY", "NPM_CONFIG_CACHE"}
	for _, v := range allowed {
		if !cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be allowed", v)
		}
	}
	blocked := []string{"GITHUB_TOKEN", "AWS_SECRET_KEY", "NPM_TOKEN", "NODE"}
	for _, v := range blocked {
		if cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be blocked", v)
		}
	}
}

func TestIsEnvAllowed_WildcardAllow(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{Allow: []string{"*"}},
	}
	for _, v := range []string{"PATH", "HOME", "GITHUB_TOKEN", "AWS_SECRET_KEY", "ANY_VAR"} {
		if !cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be allowed by wildcard", v)
		}
	}
}

func TestIsEnvAllowed_EmptyAllow(t *testing.T) {
	cfg := &Config{Environment: EnvironmentConfig{}}
	if cfg.IsEnvAllowed("PATH") {
		t.Error("empty allow should block everything")
	}
}

// --- SubcommandBypass ---

func TestIsSubcommandBypassed_SimpleMatch(t *testing.T) {
	cfg := &Config{SubcommandBypass: []string{`^activate\b`, `^deactivate\b`}}

	bypassed := [][]string{
		{"activate", "myenv"},
		{"deactivate"},
		{"activate"},
	}
	for _, args := range bypassed {
		if !cfg.IsSubcommandBypassed(args) {
			t.Errorf("expected %v to be bypassed", args)
		}
	}

	notBypassed := [][]string{
		{"install", "numpy"},
		{"update", "--all"},
		{"create", "-n", "myenv"},
		{"run", "-n", "myenv", "activate"}, // activate is not the subcommand
		{},
	}
	for _, args := range notBypassed {
		if cfg.IsSubcommandBypassed(args) {
			t.Errorf("expected %v not to be bypassed", args)
		}
	}
}

func TestIsSubcommandBypassed_FlagsBeforeSubcommand(t *testing.T) {
	// Pattern used in conda.yaml: zero or more -x/--xx/--xx=val flags before subcommand.
	cfg := &Config{SubcommandBypass: []string{`^(-{1,2}\S+\s+)*activate\b`}}

	bypassed := [][]string{
		{"activate", "myenv"},                       // no flags
		{"-v", "activate", "myenv"},                 // one short flag
		{"--no-plugins", "activate", "myenv"},       // one long flag
		{"--no-plugins", "-v", "activate", "myenv"}, // mixed, multiple
		{"-v", "--no-plugins", "-q", "activate"},    // many flags
		{"--name=myenv", "activate", "myenv"},       // inline-value flag (--flag=val)
	}
	for _, args := range bypassed {
		if !cfg.IsSubcommandBypassed(args) {
			t.Errorf("expected %v to be bypassed", args)
		}
	}

	notBypassed := [][]string{
		{"install", "numpy"},               // different subcommand
		{"run", "-n", "myenv", "activate"}, // activate is not the subcommand
		{"--name", "myenv", "activate"},    // spaced value-taking flag: safe failure
	}
	for _, args := range notBypassed {
		if cfg.IsSubcommandBypassed(args) {
			t.Errorf("expected %v not to be bypassed", args)
		}
	}
}

func TestIsSubcommandBypassed_EmptyList(t *testing.T) {
	cfg := &Config{}
	if cfg.IsSubcommandBypassed([]string{"activate"}) {
		t.Error("empty bypass list should bypass nothing")
	}
}

func TestIsSubcommandBypassed_EmptyArgs(t *testing.T) {
	cfg := &Config{SubcommandBypass: []string{`^activate\b`}}
	if cfg.IsSubcommandBypassed(nil) {
		t.Error("nil args should not bypass")
	}
	if cfg.IsSubcommandBypassed([]string{}) {
		t.Error("empty args should not bypass")
	}
}

func TestLoad_SubcommandBypass_ParsedFromYAML(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "conda.yaml", `
subcommand_bypass:
  - '^activate\b'
  - '^deactivate\b'
network:
  allow:
    - "tcp://*.anaconda.com:443"
`)
	cfg, err := Load(dir, "conda")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IsSubcommandBypassed([]string{"activate", "myenv"}) {
		t.Error("expected activate to be bypassed")
	}
	if !cfg.IsSubcommandBypassed([]string{"deactivate"}) {
		t.Error("expected deactivate to be bypassed")
	}
	if cfg.IsSubcommandBypassed([]string{"install", "numpy"}) {
		t.Error("expected install not to be bypassed")
	}
}

// --- InstallConfig ---

func TestLoad_Install_ExeVar(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "conda.yaml", `
install:
  method: exe_var
  var: CONDA_EXE
`)
	cfg, err := Load(dir, "conda")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Install.Method != "exe_var" {
		t.Errorf("method = %q, want exe_var", cfg.Install.Method)
	}
	if cfg.Install.Var != "CONDA_EXE" {
		t.Errorf("var = %q, want CONDA_EXE", cfg.Install.Var)
	}
}

func TestLoad_Install_AliasDefault(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "npm.yaml", `
network:
  allow:
    - "tcp://*.npmjs.org:443"
`)
	cfg, err := Load(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Install.Method != "" {
		t.Errorf("expected empty method for tool without install section, got %q", cfg.Install.Method)
	}
}

func TestLoad_Install_ExeVar_MissingVar(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
install:
  method: exe_var
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error when exe_var method has no var")
	}
	if !strings.Contains(err.Error(), "install.var") {
		t.Errorf("error should mention install.var, got: %v", err)
	}
}

func TestLoad_Install_InvalidMethod(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
install:
  method: unknown
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for unknown install method")
	}
	if !strings.Contains(err.Error(), "install.method") {
		t.Errorf("error should mention install.method, got: %v", err)
	}
}

// --- firstPositional ---

func TestFirstPositional_NoFlags(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"install", "foo"}, "install"},
		{[]string{"run", "test"}, "run"},
		{[]string{}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := firstPositional(tc.args); got != tc.want {
			t.Errorf("firstPositional(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestFirstPositional_FlagsBeforeSubcommand(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		// Boolean flags (most common case before npm subcommands).
		{[]string{"--option1", "install"}, "install"},
		{[]string{"--option2=test", "install"}, "install"},
		{[]string{"--option1", "--option2=test", "-v", "install"}, "install"},
		// --flag=value forms are correctly skipped.
		{[]string{"--workspace=packages/foo", "install"}, "install"},
		// Limitation: spaced-value flags (--workspace foo) cause the value token
		// to be returned instead of the following subcommand. This is a known,
		// documented limitation — use the `when` regex field for such tools.
		{[]string{"--workspace", "packages/foo", "install"}, "packages/foo"},
	}
	for _, tc := range cases {
		if got := firstPositional(tc.args); got != tc.want {
			t.Errorf("firstPositional(%v) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

// --- EvaluateForcedArgs ---

func TestEvaluateForcedArgs_NoRules(t *testing.T) {
	cfg := &Config{}
	got, err := cfg.EvaluateForcedArgs([]string{"install", "foo"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected no forced args, got %v", got)
	}
}

func TestEvaluateForcedArgs_SubcommandMatch(t *testing.T) {
	cfg := &Config{
		Args: ArgsConfig{
			ForcedAppend: []ForcedAppendRule{
				{Subcommands: []string{"install", "i"}, Append: []string{"--flag"}},
			},
		},
	}
	now := time.Now()

	match := [][]string{
		{"install", "foo"},
		{"i", "foo"},
		{"--verbose", "install", "foo"}, // boolean flag before subcommand
		{"--workspace=pkg", "install"},  // --flag=value before subcommand
	}
	for _, args := range match {
		got, err := cfg.EvaluateForcedArgs(args, now)
		if err != nil {
			t.Fatalf("args=%v: %v", args, err)
		}
		if len(got) != 1 || got[0] != "--flag" {
			t.Errorf("args=%v: expected [--flag], got %v", args, got)
		}
	}

	nomatch := [][]string{
		{"run", "test"},
		{"publish"},
		{"ci"},
		{},
	}
	for _, args := range nomatch {
		got, err := cfg.EvaluateForcedArgs(args, now)
		if err != nil {
			t.Fatalf("args=%v: %v", args, err)
		}
		if len(got) != 0 {
			t.Errorf("args=%v: expected no forced args, got %v", args, got)
		}
	}
}

func TestEvaluateForcedArgs_SkipIfPresent(t *testing.T) {
	cfg := &Config{
		Args: ArgsConfig{
			ForcedAppend: []ForcedAppendRule{
				{
					Subcommands:   []string{"install"},
					SkipIfPresent: "--before",
					Append:        []string{"--before=2026-01-01"},
				},
			},
		},
	}
	now := time.Now()

	// Already has --before=...: should be suppressed.
	got, err := cfg.EvaluateForcedArgs([]string{"install", "--before=2025-01-01", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected suppression when --before= present, got %v", got)
	}

	// Already has --before (next-arg form): also suppressed.
	got, err = cfg.EvaluateForcedArgs([]string{"install", "--before", "2025-01-01", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected suppression when --before next-arg present, got %v", got)
	}

	// No --before: should inject.
	got, err = cfg.EvaluateForcedArgs([]string{"install", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("expected injection when --before absent, got %v", got)
	}
}

func TestEvaluateForcedArgs_WhenRegex(t *testing.T) {
	cfg := &Config{
		Args: ArgsConfig{
			ForcedAppend: []ForcedAppendRule{
				{When: `^install\b`, Append: []string{"--flag"}},
			},
		},
	}
	now := time.Now()

	got, err := cfg.EvaluateForcedArgs([]string{"install", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "--flag" {
		t.Errorf("expected [--flag], got %v", got)
	}

	got, err = cfg.EvaluateForcedArgs([]string{"run", "install"}, now) // install is not first
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected no match when install not at start, got %v", got)
	}
}

func TestEvaluateForcedArgs_TemplateEvaluation(t *testing.T) {
	cfg := &Config{
		Args: ArgsConfig{
			ForcedAppend: []ForcedAppendRule{
				{Subcommands: []string{"install"}, Append: []string{"--before={{ days_ago 7 }}"}},
			},
		},
	}
	now := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)
	want := "--before=2026-03-24"

	got, err := cfg.EvaluateForcedArgs([]string{"install"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != want {
		t.Errorf("got %v, want [%s]", got, want)
	}
}

func TestEvaluateForcedArgs_SubcommandAndWhenBothRequired(t *testing.T) {
	// Both Subcommands and When must match.
	cfg := &Config{
		Args: ArgsConfig{
			ForcedAppend: []ForcedAppendRule{
				{
					Subcommands: []string{"install"},
					When:        `--save-dev`,
					Append:      []string{"--flag"},
				},
			},
		},
	}
	now := time.Now()

	// Subcommand matches, When matches.
	got, err := cfg.EvaluateForcedArgs([]string{"install", "--save-dev", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("expected match, got %v", got)
	}

	// Subcommand matches, When does not.
	got, err = cfg.EvaluateForcedArgs([]string{"install", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected no match when When does not match, got %v", got)
	}

	// When matches, Subcommand does not.
	got, err = cfg.EvaluateForcedArgs([]string{"ci", "--save-dev"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("expected no match when Subcommand does not match, got %v", got)
	}
}

func TestLoad_ForcedAppend_ParsedFromYAML(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "npm.yaml", `
args:
  forced_append:
    - subcommands: [install, i]
      skip_if_present: '--before'
      append:
        - '--before={{ days_ago 7 }}'
`)
	cfg, err := Load(dir, "npm")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Args.ForcedAppend) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(cfg.Args.ForcedAppend))
	}
	rule := cfg.Args.ForcedAppend[0]
	if len(rule.Subcommands) != 2 || rule.Subcommands[0] != "install" || rule.Subcommands[1] != "i" {
		t.Errorf("subcommands = %v, want [install i]", rule.Subcommands)
	}
	if rule.SkipIfPresent != "--before" {
		t.Errorf("skip_if_present = %q, want --before", rule.SkipIfPresent)
	}
	if len(rule.Append) != 1 || rule.Append[0] != "--before={{ days_ago 7 }}" {
		t.Errorf("append = %v", rule.Append)
	}

	now := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)
	got, err := cfg.EvaluateForcedArgs([]string{"install", "foo"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "--before=2026-03-24" {
		t.Errorf("got %v, want [--before=2026-03-24]", got)
	}
}

func TestLoad_ForcedAppend_InvalidWhenRegex(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
args:
  forced_append:
    - when: '[invalid'
      append:
        - '--flag'
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for invalid when regex")
	}
	if !strings.Contains(err.Error(), "forced_append") {
		t.Errorf("error should mention forced_append, got: %v", err)
	}
}

func TestLoad_ForcedAppend_InvalidTemplate(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
args:
  forced_append:
    - subcommands: [install]
      append:
        - '--before={{ unknown_func 7 }}'
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for invalid template function")
	}
	if !strings.Contains(err.Error(), "forced_append") {
		t.Errorf("error should mention forced_append, got: %v", err)
	}
}

func TestLoad_SubcommandBypass_InvalidRegex(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
subcommand_bypass:
  - '[invalid'
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for invalid regex pattern")
	}
	if !strings.Contains(err.Error(), "subcommand_bypass") {
		t.Errorf("error should mention subcommand_bypass, got: %v", err)
	}
}

// --- Share ---

func TestLoad_Share_ValidNamespaces(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
share: [uts]
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Share) != 1 || cfg.Share[0] != "uts" {
		t.Errorf("share = %v, want [uts]", cfg.Share)
	}
}

// share: [pid] leaves the sandbox no isolation from the user's other
// processes, so like net it is a per-project decision: a profile may not set
// it, and the error says where it can be set.
func TestLoad_Share_PidRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", "share: [pid, ipc]\n")
	_, err := Load(dir, "tool")
	if err == nil || !strings.Contains(err.Error(), `share: "pid" is only allowed in a registered workspace`) {
		t.Errorf("err = %v", err)
	}
}

func TestLoad_Share_Ipc(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
share: [ipc]
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Share) != 1 || cfg.Share[0] != "ipc" {
		t.Errorf("share = %v, want [ipc]", cfg.Share)
	}
}

// A profile may share uts and ipc; pid and net are workspace-only.
func TestLoad_Share_ProfileNamespaces(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
share: [uts, ipc]
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Share) != 2 {
		t.Errorf("share = %v, want [uts ipc]", cfg.Share)
	}
}

func TestLoad_Share_NetRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
share: [net]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error when share includes net")
	}
	if !strings.Contains(err.Error(), "net") {
		t.Errorf("error should mention net, got: %v", err)
	}
}

func TestLoad_Share_UnknownNamespace(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
share: [bogus]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for unknown namespace")
	}
	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error should mention bogus, got: %v", err)
	}
}

func TestLoad_Share_Empty(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
network:
  allow:
    - "tcp://*.example.com:443"
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Share) != 0 {
		t.Errorf("expected empty share, got %v", cfg.Share)
	}
}

// --- DevBind ---

func TestLoad_DevBind_ParsedFromYAML(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
filesystem:
  dev_bind:
    - "/dev/dri"
    - "/dev/shm"
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Filesystem.DevBind) != 2 {
		t.Fatalf("dev_bind = %v, want 2 entries", cfg.Filesystem.DevBind)
	}
	if cfg.Filesystem.DevBind[0].Host != "/dev/dri" || cfg.Filesystem.DevBind[1].Host != "/dev/shm" {
		t.Errorf("dev_bind = %v, want [/dev/dri /dev/shm]", cfg.Filesystem.DevBind)
	}
}

// --- DBus ---

func TestLoad_DBus_SessionOnly(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
dbus:
  session:
    talk:
      - org.freedesktop.portal.OpenURI
      - org.freedesktop.portal.FileChooser
    see:
      - org.freedesktop.portal.Desktop
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil {
		t.Fatal("expected dbus config to be set")
	}
	if cfg.DBus.Session == nil {
		t.Fatal("expected session config to be set")
	}
	if len(cfg.DBus.Session.Talk) != 2 {
		t.Errorf("session.talk = %v, want 2 entries", cfg.DBus.Session.Talk)
	}
	if len(cfg.DBus.Session.See) != 1 {
		t.Errorf("session.see = %v, want 1 entry", cfg.DBus.Session.See)
	}
	if cfg.DBus.System != nil {
		t.Errorf("expected system config to be nil, got %v", cfg.DBus.System)
	}
}

func TestLoad_DBus_SystemWithCall(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
dbus:
  system:
    talk:
      - org.bluez
    call:
      - org.bluez.Adapter1.StartDiscovery
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil || cfg.DBus.System == nil {
		t.Fatal("expected system config to be set")
	}
	if len(cfg.DBus.System.Talk) != 1 || cfg.DBus.System.Talk[0] != "org.bluez" {
		t.Errorf("system.talk = %v", cfg.DBus.System.Talk)
	}
	if len(cfg.DBus.System.Call) != 1 {
		t.Errorf("system.call = %v, want 1 entry", cfg.DBus.System.Call)
	}
}

func TestLoad_DBus_BothBuses(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
dbus:
  session:
    talk:
      - org.freedesktop.portal.OpenURI
  system:
    talk:
      - org.bluez
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil {
		t.Fatal("expected dbus config")
	}
	if cfg.DBus.Session == nil || cfg.DBus.System == nil {
		t.Fatal("expected both session and system configs")
	}
}

func TestLoad_DBus_NotSet(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
network:
  allow:
    - "tcp://*.example.com:443"
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus != nil {
		t.Errorf("expected nil dbus config, got %v", cfg.DBus)
	}
}

// --- Include ---

func TestResolve_Include_UnionsNetworkAllow(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "npm.yaml", `
network:
  allow:
    - "tcp://*.npmjs.org:443"
filesystem:
  rw:
    - "$HOME/.npm"
  ro:
    - "/usr/lib/node_modules"
environment:
  allow:
    - NODE_*
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - npm
network:
  allow:
    - "tcp://*.example.com:443"
filesystem:
  rw:
    - "$PWD"
environment:
  allow:
    - PATH
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	// Network: parent + npm entries unioned.
	wantHosts := map[string]bool{
		"registry.npmjs.org": true,
		"api.example.com":    true,
	}
	for h, want := range wantHosts {
		if allows(cfg, h) != want {
			t.Errorf("allows(%q) = %v, want %v", h, !want, want)
		}
	}
	// Filesystem: unioned.
	rwSet := sliceToSet(mountHosts(cfg.Filesystem.RW))
	if !rwSet["$PWD"] || !rwSet["$HOME/.npm"] {
		t.Errorf("rw = %v, want $PWD and $HOME/.npm", cfg.Filesystem.RW)
	}
	roSet := sliceToSet(mountHosts(cfg.Filesystem.RO))
	if !roSet["/usr/lib/node_modules"] {
		t.Errorf("ro = %v, want /usr/lib/node_modules", cfg.Filesystem.RO)
	}
	// Environment: unioned.
	if !cfg.IsEnvAllowed("PATH") {
		t.Error("expected PATH to be allowed")
	}
	if !cfg.IsEnvAllowed("NODE_ENV") {
		t.Error("expected NODE_ENV to be allowed (from included npm)")
	}
}

func TestResolve_Include_MultipleTools(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "npm.yaml", `
network:
  allow:
    - "tcp://*.npmjs.org:443"
environment:
  allow:
    - NODE_*
`)
	writeYAML(t, dir, "pip3.yaml", `
network:
  allow:
    - "tcp://pypi.org:443"
    - "tcp://*.pythonhosted.org:443"
environment:
  allow:
    - PIP_*
    - VIRTUAL_ENV
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - npm
  - pip3
environment:
  allow:
    - PATH
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	// All network entries from both includes should be present.
	if !allows(cfg, "registry.npmjs.org") {
		t.Error("expected registry.npmjs.org allowed (from npm)")
	}
	if !allows(cfg, "pypi.org") {
		t.Error("expected pypi.org allowed (from pip3)")
	}
	// All env entries from both includes + parent.
	for _, v := range []string{"PATH", "NODE_ENV", "PIP_INDEX_URL", "VIRTUAL_ENV"} {
		if !cfg.IsEnvAllowed(v) {
			t.Errorf("expected %q to be allowed", v)
		}
	}
}

func TestResolve_Include_Deduplication(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
network:
  allow:
    - "tcp://*.example.com:443"
filesystem:
  rw:
    - "$PWD"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.example.com:443"
filesystem:
  rw:
    - "$PWD"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Network.Allow) != 1 {
		t.Errorf("expected 1 network allow entry (deduped), got %v", cfg.Network.Allow)
	}
	if len(cfg.Filesystem.RW) != 1 {
		t.Errorf("expected 1 filesystem rw entry (deduped), got %v", cfg.Filesystem.RW)
	}
}

func TestResolve_Include_DepthOneOnly(t *testing.T) {
	dir := t.TempDir()
	// grandchild has a host that should NOT appear in parent.
	writeYAML(t, dir, "grandchild.yaml", `
network:
  allow:
    - "tcp://*.grandchild.example:443"
`)
	writeYAML(t, dir, "child.yaml", `
include:
  - grandchild
network:
  allow:
    - "tcp://*.child.example:443"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - child
network:
  allow:
    - "tcp://*.parent.example:443"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "api.parent.example") {
		t.Error("expected *.parent.example allowed")
	}
	if !allows(cfg, "api.child.example") {
		t.Error("expected *.child.example allowed (depth 1 include)")
	}
	// grandchild's entries should NOT be present — depth > 1.
	if allows(cfg, "api.grandchild.example") {
		t.Error("expected *.grandchild.example blocked (depth > 1 include)")
	}
}

func TestResolve_Include_DoesNotInheritBehavior(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
network:
  allow:
    - "tcp://*.sub.example:443"
subcommand_bypass:
  - '^activate\b'
install:
  method: exe_var
  var: SUB_EXE
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.parent.example:443"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	// Capability fields should be merged.
	if !allows(cfg, "api.sub.example") {
		t.Error("expected sub network entries to be merged")
	}
	// Behavior fields should NOT be inherited.
	if len(cfg.SubcommandBypass) != 0 {
		t.Errorf("subcommand_bypass should not be inherited, got %v", cfg.SubcommandBypass)
	}
	if cfg.Install.Method != "" {
		t.Errorf("install should not be inherited, got method=%q", cfg.Install.Method)
	}
}

func TestResolve_Include_MissingTool_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "parent.yaml", `
include:
  - nonexistent
`)
	_, _, err := Resolve(dir, "", "parent")
	if err == nil {
		t.Fatal("expected error for missing included tool")
	}
	if !strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("error should mention nonexistent, got: %v", err)
	}
}

func TestResolve_Include_InvalidToolName_ReturnsError(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "parent.yaml", `
include:
  - "../escape"
`)
	_, _, err := Resolve(dir, "", "parent")
	if err == nil {
		t.Fatal("expected error for invalid include name")
	}
}

func TestResolve_Include_FallsBackToShareDir(t *testing.T) {
	configDir := t.TempDir()
	shareDir := t.TempDir()
	// Parent in configDir, included tool only in shareDir.
	writeYAML(t, configDir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.parent.example:443"
`)
	writeYAML(t, shareDir, "sub.yaml", `
network:
  allow:
    - "tcp://*.sub.example:443"
`)
	cfg, _, err := Resolve(configDir, shareDir, "parent")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "api.sub.example") {
		t.Error("expected sub.example allowed (resolved from shareDir)")
	}
}

func TestResolve_Include_DevBind(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "gui.yaml", `
filesystem:
  dev_bind:
    - "/dev/dri"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - gui
filesystem:
  dev_bind:
    - "/dev/shm"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	devSet := sliceToSet(mountHosts(cfg.Filesystem.DevBind))
	if !devSet["/dev/shm"] || !devSet["/dev/dri"] {
		t.Errorf("dev_bind = %v, want /dev/shm and /dev/dri", cfg.Filesystem.DevBind)
	}
}

// A bare entry (no scheme, no port) loads and means tcp://...:443; a portless
// udp:// entry is an error.
func TestLoad_BareEntryDefaults(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", "network:\n  allow:\n    - \"*.npmjs.org\"\n")
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CheckNet(ProtoTCP, "registry.npmjs.org", 443).Allowed || cfg.CheckNet(ProtoTCP, "registry.npmjs.org", 80).Allowed {
		t.Error("a bare entry should allow tcp/443 only")
	}

	writeYAML(t, dir, "udptool.yaml", "network:\n  allow:\n    - \"udp://dns.example.com\"\n")
	if _, err := Load(dir, "udptool"); err == nil || !strings.Contains(err.Error(), "udp:// entry needs a port") {
		t.Errorf("err = %v, want a udp port error", err)
	}
}

func TestResolve_Include_EmptyList(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
include: []
network:
  allow:
    - "tcp://*.example.com:443"
`)
	cfg, _, err := Resolve(dir, "", "tool")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "api.example.com") {
		t.Error("expected api.example.com allowed")
	}
}

func TestLoadProfile_DirectPath_ResolvesIncludes(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
network:
  allow:
    - "tcp://*.sub.example:443"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.parent.example:443"
`)
	cfg, toolName, _, err := LoadProfile(dir, "", dir+"/parent.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if toolName != "parent" {
		t.Errorf("toolName = %q, want parent", toolName)
	}
	if !allows(cfg, "api.sub.example") {
		t.Error("expected sub.example allowed when loading by direct path")
	}
}

func TestResolve_Include_Share(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "gui.yaml", `
share: [ipc]
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - gui
share: [uts]
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	shareSet := sliceToSet(cfg.Share)
	if !shareSet["ipc"] || !shareSet["uts"] {
		t.Errorf("share = %v, want [uts ipc]", cfg.Share)
	}
}

func TestResolve_Include_Share_Dedup(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
share: [ipc]
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
share: [ipc]
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Share) != 1 {
		t.Errorf("expected 1 share entry (deduped), got %v", cfg.Share)
	}
}

func TestResolve_Include_DBus_SessionMerge(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
dbus:
  session:
    talk:
      - org.freedesktop.portal.OpenURI
    see:
      - org.freedesktop.portal.Desktop
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
dbus:
  session:
    talk:
      - org.freedesktop.portal.FileChooser
    call:
      - org.freedesktop.portal.OpenURI.OpenURI
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil || cfg.DBus.Session == nil {
		t.Fatal("expected dbus.session to be set")
	}
	talkSet := sliceToSet(cfg.DBus.Session.Talk)
	if !talkSet["org.freedesktop.portal.OpenURI"] || !talkSet["org.freedesktop.portal.FileChooser"] {
		t.Errorf("session.talk = %v, want both OpenURI and FileChooser", cfg.DBus.Session.Talk)
	}
	seeSet := sliceToSet(cfg.DBus.Session.See)
	if !seeSet["org.freedesktop.portal.Desktop"] {
		t.Errorf("session.see = %v, want Desktop", cfg.DBus.Session.See)
	}
	if len(cfg.DBus.Session.Call) != 1 {
		t.Errorf("session.call = %v, want 1 entry", cfg.DBus.Session.Call)
	}
}

func TestResolve_Include_DBus_IncludedOnlyHasDBus(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
dbus:
  session:
    talk:
      - org.freedesktop.portal.OpenURI
  system:
    talk:
      - org.bluez
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.example.com:443"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil {
		t.Fatal("expected dbus to be inherited from include")
	}
	if cfg.DBus.Session == nil || len(cfg.DBus.Session.Talk) != 1 {
		t.Errorf("session.talk = %v, want [OpenURI]", cfg.DBus.Session.Talk)
	}
	if cfg.DBus.System == nil || len(cfg.DBus.System.Talk) != 1 {
		t.Errorf("system.talk = %v, want [bluez]", cfg.DBus.System.Talk)
	}
}

func TestResolve_Include_DBus_BothNil(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
network:
  allow:
    - "tcp://*.sub.example:443"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus != nil {
		t.Errorf("expected nil dbus when neither parent nor include has dbus, got %v", cfg.DBus)
	}
}

func TestResolve_Include_DBus_SystemMerge(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
dbus:
  system:
    talk:
      - org.bluez
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
dbus:
  system:
    talk:
      - org.freedesktop.NetworkManager
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBus == nil || cfg.DBus.System == nil {
		t.Fatal("expected dbus.system to be set")
	}
	talkSet := sliceToSet(cfg.DBus.System.Talk)
	if !talkSet["org.bluez"] || !talkSet["org.freedesktop.NetworkManager"] {
		t.Errorf("system.talk = %v, want both bluez and NetworkManager", cfg.DBus.System.Talk)
	}
}

// --- ForwardSandboxToHost ---

func TestLoad_ForwardSandboxToHost_ValidRange(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_sandbox_to_host: [3000, 8080, 65535, 1024]
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ForwardSandboxToHost) != 4 {
		t.Fatalf("forward_sandbox_to_host = %v, want 4 entries", cfg.ForwardSandboxToHost)
	}
}

func TestLoad_ForwardSandboxToHost_PrivilegedRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_sandbox_to_host: [80]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for privileged port 80")
	}
	if !strings.Contains(err.Error(), "80") {
		t.Errorf("error should mention port 80, got: %v", err)
	}
}

func TestLoad_ForwardSandboxToHost_TooLargeRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_sandbox_to_host: [70000]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for port 70000")
	}
	if !strings.Contains(err.Error(), "70000") {
		t.Errorf("error should mention port 70000, got: %v", err)
	}
}

func TestLoad_ForwardSandboxToHost_Empty(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
network:
  allow:
    - "tcp://*.example.com:443"
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ForwardSandboxToHost) != 0 {
		t.Errorf("expected empty ports, got %v", cfg.ForwardSandboxToHost)
	}
}

func TestResolve_Include_ForwardSandboxToHost_NotInherited(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
forward_sandbox_to_host: [3000, 3001]
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
forward_sandbox_to_host: [8080]
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ForwardSandboxToHost) != 1 || cfg.ForwardSandboxToHost[0] != 8080 {
		t.Errorf("forward_sandbox_to_host = %v, want [8080] (included tool's ports must not be inherited)", cfg.ForwardSandboxToHost)
	}
}

// --- ForwardHostToSandbox ---

func TestLoad_ForwardHostToSandbox_ValidRange(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_host_to_sandbox: [3000, 8080, 65535, 1024]
`)
	cfg, err := Load(dir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ForwardHostToSandbox) != 4 {
		t.Fatalf("forward_host_to_sandbox = %v, want 4 entries", cfg.ForwardHostToSandbox)
	}
}

func TestLoad_ForwardHostToSandbox_PrivilegedRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_host_to_sandbox: [80]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for privileged port 80")
	}
	if !strings.Contains(err.Error(), "forward_host_to_sandbox") || !strings.Contains(err.Error(), "80") {
		t.Errorf("error should mention forward_host_to_sandbox and port 80, got: %v", err)
	}
}

func TestLoad_ForwardHostToSandbox_TooLargeRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_host_to_sandbox: [70000]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for port 70000")
	}
	if !strings.Contains(err.Error(), "70000") {
		t.Errorf("error should mention port 70000, got: %v", err)
	}
}

func TestResolve_Include_ForwardHostToSandbox_NotInherited(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
forward_host_to_sandbox: [3000, 5432]
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
forward_host_to_sandbox: [8080]
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ForwardHostToSandbox) != 1 || cfg.ForwardHostToSandbox[0] != 8080 {
		t.Errorf("forward_host_to_sandbox = %v, want [8080] (included tool's ports must not be inherited)", cfg.ForwardHostToSandbox)
	}
}

// --- Port overlap ---

func TestCheckPortOverlap_NoOverlap(t *testing.T) {
	if err := CheckPortOverlap([]int{3000, 3100}, []int{5432, 6379}); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestCheckPortOverlap_Overlap(t *testing.T) {
	err := CheckPortOverlap([]int{3000, 8080}, []int{5432, 3000})
	if err == nil {
		t.Fatal("expected error for overlapping port 3000")
	}
	if !strings.Contains(err.Error(), "3000") {
		t.Errorf("error should mention port 3000, got: %v", err)
	}
}

func TestCheckPortOverlap_EmptyLists(t *testing.T) {
	if err := CheckPortOverlap(nil, []int{3000}); err != nil {
		t.Errorf("unexpected error with nil sandbox-to-host: %v", err)
	}
	if err := CheckPortOverlap([]int{3000}, nil); err != nil {
		t.Errorf("unexpected error with nil host-to-sandbox: %v", err)
	}
	if err := CheckPortOverlap(nil, nil); err != nil {
		t.Errorf("unexpected error with both nil: %v", err)
	}
}

func TestLoad_PortOverlap_Rejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
forward_sandbox_to_host: [3000, 8080]
forward_host_to_sandbox: [3000, 5432]
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error for overlapping port 3000")
	}
	if !strings.Contains(err.Error(), "3000") || !strings.Contains(err.Error(), "forward_sandbox_to_host") {
		t.Errorf("error should mention port 3000 and forward_sandbox_to_host, got: %v", err)
	}
}

// --- Environment: Overwrite ---

func TestLoad_EnvironmentOverwrite_Parsed(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
environment:
  allow:
    - PATH
  overwrite:
    npm_config_before: "2026-01-01"
    FOO: bar
`)
	cfg, _, err := Resolve(dir, "", "tool")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment.Overwrite["npm_config_before"] != "2026-01-01" {
		t.Errorf("got %q, want 2026-01-01", cfg.Environment.Overwrite["npm_config_before"])
	}
	if cfg.Environment.Overwrite["FOO"] != "bar" {
		t.Errorf("got %q, want bar", cfg.Environment.Overwrite["FOO"])
	}
}

func TestLoad_EnvironmentOverwrite_InvalidTemplate(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
environment:
  overwrite:
    BAD: "{{ unknown_func 7 }}"
`)
	_, _, err := Resolve(dir, "", "tool")
	if err == nil {
		t.Fatal("expected error for invalid template")
	}
	if !strings.Contains(err.Error(), "environment.overwrite") {
		t.Errorf("error should mention environment.overwrite: %v", err)
	}
}

// PSHIELD is set by pshield in every sandbox; a profile cannot overwrite it.
func TestLoad_EnvironmentOverwrite_SandboxVarRejected(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
environment:
  overwrite:
    PSHIELD: "0"
`)
	_, _, err := Resolve(dir, "", "tool")
	if err == nil || !strings.Contains(err.Error(), "PSHIELD is set by pshield") {
		t.Fatalf("overwrite of PSHIELD: %v", err)
	}
}

func TestEvaluateEnvOverwrites_Plain(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{
			Overwrite: map[string]string{"FOO": "bar", "BAZ": "qux"},
		},
	}
	got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if got["FOO"] != "bar" || got["BAZ"] != "qux" {
		t.Errorf("got %v", got)
	}
}

func TestEvaluateEnvOverwrites_Template(t *testing.T) {
	cfg := &Config{
		Environment: EnvironmentConfig{
			Overwrite: map[string]string{"npm_config_before": "{{ days_ago 7 }}"},
		},
	}
	ref := time.Date(2026, 4, 3, 0, 0, 0, 0, time.UTC)
	got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: ref})
	if err != nil {
		t.Fatal(err)
	}
	want := "2026-03-27"
	if got["npm_config_before"] != want {
		t.Errorf("got %q, want %q", got["npm_config_before"], want)
	}
}

func TestEvaluateEnvOverwrites_Empty(t *testing.T) {
	cfg := &Config{}
	got, _, err := cfg.EvaluateEnvOverwrites(ContentParams{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("expected nil, got %v", got)
	}
}

func TestResolve_Include_OverwriteMerged(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "child.yaml", `
environment:
  overwrite:
    CHILD_VAR: child_val
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - child
environment:
  overwrite:
    PARENT_VAR: parent_val
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment.Overwrite["PARENT_VAR"] != "parent_val" {
		t.Error("expected PARENT_VAR=parent_val")
	}
	if cfg.Environment.Overwrite["CHILD_VAR"] != "child_val" {
		t.Error("expected CHILD_VAR=child_val from included tool")
	}
}

func TestResolve_Include_OverwriteBaseWins(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "child.yaml", `
environment:
  overwrite:
    SHARED: child_val
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - child
environment:
  overwrite:
    SHARED: parent_val
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Environment.Overwrite["SHARED"] != "parent_val" {
		t.Errorf("expected base to win, got %q", cfg.Environment.Overwrite["SHARED"])
	}
}

func TestResolve_YmlExtension(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "mvn.yml", `
network:
  allow:
    - "tcp://*.maven.org:443"
`)
	cfg, p, err := Resolve(dir, "", "mvn")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "repo.maven.org") {
		t.Error("expected *.maven.org allowed from .yml profile")
	}
	if !strings.HasSuffix(p, "mvn.yml") {
		t.Errorf("resolved path = %q, want suffix mvn.yml", p)
	}
}

func TestResolve_YamlPreferredOverYml(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
network:
  allow:
    - "tcp://yaml.example.com:443"
`)
	writeYAML(t, dir, "tool.yml", `
network:
  allow:
    - "tcp://yml.example.com:443"
`)
	cfg, p, err := Resolve(dir, "", "tool")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(p, "tool.yaml") {
		t.Errorf("resolved path = %q, want canonical .yaml to win", p)
	}
	if !allows(cfg, "yaml.example.com") || allows(cfg, "yml.example.com") {
		t.Error("expected .yaml profile to be the one loaded")
	}
}

func TestResolve_YmlFallsBackToShareDir(t *testing.T) {
	configDir := t.TempDir()
	shareDir := t.TempDir()
	writeYAML(t, shareDir, "tool.yml", `
network:
  allow:
    - "tcp://*.share.example:443"
`)
	cfg, p, err := Resolve(configDir, shareDir, "tool")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "api.share.example") {
		t.Error("expected .yml profile resolved from shareDir")
	}
	if !strings.HasSuffix(p, "tool.yml") {
		t.Errorf("resolved path = %q, want suffix tool.yml", p)
	}
}

func TestResolve_Include_YmlExtension(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yml", `
network:
  allow:
    - "tcp://*.sub.example:443"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
network:
  allow:
    - "tcp://*.parent.example:443"
`)
	cfg, _, err := Resolve(dir, "", "parent")
	if err != nil {
		t.Fatal(err)
	}
	if !allows(cfg, "api.sub.example") {
		t.Error("expected included .yml profile's allowlist to be unioned in")
	}
}

func TestResolve_YmlParseErrorSurfaced(t *testing.T) {
	dir := t.TempDir()
	// Only a malformed .yml exists; the not-found .yaml must not mask the parse error.
	writeYAML(t, dir, "tool.yml", "network: [this is: not valid")
	if _, _, err := Resolve(dir, "", "tool"); err == nil {
		t.Fatal("expected parse error from malformed .yml, got nil")
	}
}

// The service refuses a token labelled with a dotted tool name, so a file
// that would derive one is refused before a sandbox starts.
func TestLoadProfile_DirectPath_RejectsInvalidToolName(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "build.images.yaml", "network:\n  allow: []\n")
	if _, _, _, err := LoadProfile(dir, "", filepath.Join(dir, "build.images.yaml")); err == nil {
		t.Error("expected an error for a profile file whose tool name holds a dot")
	}
}

func TestLoadProfile_DirectPath_YmlName(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "mvn.yml", `
network:
  allow:
    - "tcp://*.maven.org:443"
`)
	_, toolName, _, err := LoadProfile(dir, "", filepath.Join(dir, "mvn.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if toolName != "mvn" {
		t.Errorf("toolName = %q, want mvn", toolName)
	}
}

// --- entrypoint ---

func TestLoad_Entrypoint_ParsedFromYAML(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "nvm.yaml", `
entrypoint:
  - bash
  - "-c"
  - 'nvm "$@"'
  - nvm
`)
	cfg, err := Load(dir, "nvm")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bash", "-c", `nvm "$@"`, "nvm"}
	if len(cfg.Entrypoint) != len(want) {
		t.Fatalf("entrypoint = %v, want %v", cfg.Entrypoint, want)
	}
	for i := range want {
		if cfg.Entrypoint[i] != want[i] {
			t.Errorf("entrypoint[%d] = %q, want %q", i, cfg.Entrypoint[i], want[i])
		}
	}
}

func TestLoad_Entrypoint_EmptyExecutable_IsError(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
entrypoint:
  - ""
  - "-c"
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error when entrypoint[0] is empty")
	}
	if !strings.Contains(err.Error(), "entrypoint[0]") {
		t.Errorf("error should mention entrypoint[0], got: %v", err)
	}
}

// Entrypoint is tool-specific launch behavior and must not be unioned in from
// an included profile (same policy as install/args/subcommand_bypass).
func TestEntrypoint_NotInherited(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "sub.yaml", `
entrypoint:
  - bash
  - "-c"
  - 'sub "$@"'
network:
  allow:
    - "tcp://example.com:443"
`)
	writeYAML(t, dir, "parent.yaml", `
include:
  - sub
`)
	cfg, err := Load(dir, "parent")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Entrypoint) != 0 {
		t.Errorf("entrypoint should not be inherited from include, got %v", cfg.Entrypoint)
	}
	// Sanity: capability fields still merge.
	if !allows(cfg, "example.com") {
		t.Errorf("included network.allow should still merge")
	}
}

// --- install: function method ---

func TestLoad_Install_Function(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "nvm.yaml", `
install:
  method: function
  function: |
    nvm() { pshield run nvm "$@"; }
`)
	cfg, err := Load(dir, "nvm")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Install.Method != "function" {
		t.Errorf("method = %q, want function", cfg.Install.Method)
	}
	if !strings.Contains(cfg.Install.Function, "pshield run nvm") {
		t.Errorf("function body not captured, got: %q", cfg.Install.Function)
	}
}

func TestLoad_Install_Function_MissingBody_IsError(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", `
install:
  method: function
`)
	_, err := Load(dir, "tool")
	if err == nil {
		t.Fatal("expected error when function method has no body")
	}
	if !strings.Contains(err.Error(), "install.function") {
		t.Errorf("error should mention install.function, got: %v", err)
	}
}

// mountHosts is a test helper that extracts the host paths of a mount slice.
func mountHosts(ms []Mount) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Host
	}
	return out
}

// sliceToSet is a test helper that converts a string slice to a set.
func sliceToSet(s []string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, v := range s {
		m[v] = true
	}
	return m
}

// A tool profile may start a same-path rw or ro mount with a project token;
// every other use is a load error.
func TestLoadProfile_ProjectTokens(t *testing.T) {
	for _, ok := range []string{
		"rw:\n    - \"{project_root|$PWD}/.pshield-local\"",
		"ro:\n    - \"{project_root}/vendor\"",
		"rw:\n    - \"{project_root}\"",
	} {
		dir := t.TempDir()
		writeYAML(t, dir, "tool.yaml", "filesystem:\n  "+ok+"\n")
		if _, _, _, err := LoadProfile(dir, "", filepath.Join(dir, "tool.yaml")); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []struct{ yaml, want string }{
		{"dev_bind:\n    - \"{project_root}/x\"", "project token"},
		{"rw:\n    - \"$HOME/{project_root}\"", "must start the path"},
		{"rw:\n    - \"{project_root}x\"", "followed by /"},
		{"rw:\n    - \"{project_root}/../x\"", "cannot leave the project"},
		{"rw:\n    - \"{project_root}/*\"", "glob"},
		{"rw:\n    - {host: \"{project_root}/x\", sandbox: /x}", "same path"},
		{"rw:\n    - {host: \"{project_root}/x\", file: true}", "file:"},
		{"ro:\n    - {sandbox: \"{project_root}/x\", mode: replace, content: x}", "content mount"},
	} {
		dir := t.TempDir()
		writeYAML(t, dir, "tool.yaml", "filesystem:\n  "+bad.yaml+"\n")
		_, _, _, err := LoadProfile(dir, "", filepath.Join(dir, "tool.yaml"))
		if err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: err = %v, want %q", bad.yaml, err, bad.want)
		}
	}
}

func TestLoadProfile_RejectsProjectRootTokenInRemapSandbox(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "tool.yaml", "filesystem:\n  ro:\n    - host: /opt/x\n      sandbox: \"{project_root}/x\"\n")
	if _, _, _, err := LoadProfile(dir, "", filepath.Join(dir, "tool.yaml")); err == nil {
		t.Error("expected rejection of {project_root} on the sandbox side of a remap")
	}
}

func TestLoadDefaults_RejectsProjectRootTokenInAppendLists(t *testing.T) {
	for _, field := range []string{"rw_append", "ro_append"} {
		dir := t.TempDir()
		writeYAML(t, dir, "config.yaml", "filesystem:\n  "+field+":\n    - \"{project_root}/x\"\n")
		if _, err := LoadDefaults(dir); err == nil || !strings.Contains(err.Error(), ProjectRootToken) {
			t.Errorf("filesystem.%s: expected %s rejection, got %v", field, ProjectRootToken, err)
		}
	}
}

// stop_timeout: a duration between MinStopTimeout and MaxStopTimeout, in a
// profile or config.yaml; the profile wins, then the site, then the default.
func TestStopTimeout(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "slow.yaml", "stop_timeout: 5m\n")
	cfg, err := Load(dir, "slow")
	if err != nil || cfg.StopTimeout != "5m" {
		t.Fatalf("load: %v %q", err, cfg.StopTimeout)
	}
	for _, bad := range []string{"soon", "500ms", "2h", "-1s"} {
		writeYAML(t, dir, "bad.yaml", "stop_timeout: "+bad+"\n")
		if _, err := Load(dir, "bad"); err == nil || !strings.Contains(err.Error(), "stop_timeout") {
			t.Errorf("profile stop_timeout %q: err = %v", bad, err)
		}
		writeYAML(t, dir, "config.yaml", "stop_timeout: "+bad+"\n")
		if _, err := LoadDefaults(dir); err == nil {
			t.Errorf("config.yaml stop_timeout %q accepted", bad)
		}
	}
	writeYAML(t, dir, "config.yaml", "stop_timeout: 90s\n")
	if d, err := LoadDefaults(dir); err != nil || d.StopTimeout != "90s" {
		t.Errorf("config.yaml: %v %+v", err, d)
	}

	for _, c := range []struct {
		profile, site string
		want          time.Duration
	}{
		{"", "", DefaultStopTimeout},
		{"", "90s", 90 * time.Second},
		{"5m", "90s", 5 * time.Minute},
		{"5m", "", 5 * time.Minute},
	} {
		if got := StopTimeout(c.profile, c.site); got != c.want {
			t.Errorf("StopTimeout(%q, %q) = %s, want %s", c.profile, c.site, got, c.want)
		}
	}
}

// stop_timeout is launch behavior of the tool that declares it, so include:
// does not carry it over.
func TestStopTimeout_NotInherited(t *testing.T) {
	dir := t.TempDir()
	writeYAML(t, dir, "ide.yaml", "stop_timeout: 10m\n")
	writeYAML(t, dir, "make.yaml", "include: [ide]\n")
	cfg, err := Load(dir, "make")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StopTimeout != "" {
		t.Errorf("stop_timeout inherited via include: %q", cfg.StopTimeout)
	}
}

// Unknown keys are load errors at any depth. Some typos fail open: a
// misspelled pwd.deny would otherwise leave the deny list empty.
func TestLoadDefaults_UnknownKey_IsError(t *testing.T) {
	for _, data := range []string{
		"pwd:\n  dney:\n    - /home\n",
		"workspace_hook: false\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDefaults(dir); err == nil {
			t.Errorf("%q: expected an error", data)
		}
	}
}

func TestLoad_UnknownKey_IsError(t *testing.T) {
	for _, data := range []string{
		"networks:\n  allow: [example.com]\n",
		"args:\n  forced_appnd: []\n",
		"stop_timout: 5m\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "tool.yaml"), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir, "tool"); err == nil {
			t.Errorf("%q: expected an error", data)
		}
	}
}

func TestLoad_EmptyFiles_AreFine(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"config.yaml", "tool.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadDefaults(dir); err != nil {
		t.Errorf("empty config.yaml: %v", err)
	}
	if _, err := Load(dir, "tool"); err != nil {
		t.Errorf("empty profile: %v", err)
	}
}
