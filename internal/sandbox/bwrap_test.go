// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func makeOpts(t *testing.T) Options {
	t.Helper()
	sockHost := t.TempDir() + "/proxy.sock"
	f, err := os.Create(sockHost)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	return Options{
		ToolName:         "npm",
		TokenFD:          4,
		ProxySockHost:    sockHost,
		ProxySockSandbox: "/run/pshield/proxy.sock",
		BridgeBinary:     "/usr/local/bin/pshield-bridge",
		ProxyPort:        "3128",
	}
}

func TestBuildBwrapArgs_ContainsRequiredFlags(t *testing.T) {
	cfg := &policy.Config{
		Network:    policy.NetworkConfig{},
		Filesystem: policy.FilesystemConfig{},
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH"},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", []string{"install", "foo"})
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")

	required := []string{
		"--unshare-net",
		"--unshare-pid",
		"--unshare-uts",
		"--clearenv",
		"--setenv HTTP_PROXY http://127.0.0.1:3128",
		"--setenv HTTPS_PROXY http://127.0.0.1:3128",
		"--tool npm",
		"--token-fd 4",
		"/usr/bin/npm",
		"install",
		"foo",
	}
	for _, r := range required {
		if !strings.Contains(joined, r) {
			t.Errorf("bwrap args missing %q\nfull args: %v", r, args)
		}
	}
}

func TestBuildBwrapArgs_DebugSetsPshieldDebugEnv(t *testing.T) {
	cfg := &policy.Config{Environment: policy.EnvironmentConfig{Allow: []string{"PATH"}}}

	// Without Debug the toggle must not be propagated into the sandbox, so
	// pshield-bridge stays quiet about expected port-forward failures.
	off, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(off, " "), "--setenv PSHIELD_DEBUG") {
		t.Errorf("PSHIELD_DEBUG should not be set when Debug is off\nargs: %v", off)
	}

	opts := makeOpts(t)
	opts.Debug = true
	on, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(on, " "), "--setenv PSHIELD_DEBUG 1") {
		t.Errorf("Debug mode should propagate --setenv PSHIELD_DEBUG 1\nargs: %v", on)
	}
}

func TestBuildBwrapArgs_EnvPassThrough(t *testing.T) {
	t.Setenv("NODE_ENV", "production")

	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH", "NODE_ENV"},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(strings.Join(args, " "), "--setenv NODE_ENV production") {
		t.Errorf("NODE_ENV not passed through; args: %v", args)
	}
}

func TestBuildBwrapArgs_EnvGlobPassThrough(t *testing.T) {
	t.Setenv("NODE_ENV", "production")
	t.Setenv("NODE_OPTIONS", "--max-old-space-size=4096")

	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH", "NODE_*"},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--setenv NODE_ENV production") {
		t.Errorf("NODE_ENV not passed through by glob; args: %v", args)
	}
	if !strings.Contains(joined, "--setenv NODE_OPTIONS") {
		t.Errorf("NODE_OPTIONS not passed through by glob; args: %v", args)
	}
}

func TestBuildBwrapArgs_EnvNotPassedWhenUnset(t *testing.T) {
	os.Unsetenv("NODE_ENV")

	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"NODE_ENV"},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}

	for i, a := range args {
		if a == "--setenv" && i+1 < len(args) && args[i+1] == "NODE_ENV" {
			t.Error("NODE_ENV should not be in bwrap args when not set in environment")
		}
	}
}

func TestBuildBwrapArgs_EnvNotInAllowIsBlocked(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "secret")

	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH", "NODE_ENV"},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(strings.Join(args, " "), "GITHUB_TOKEN") {
		t.Error("GITHUB_TOKEN should be blocked (not in allow list)")
	}
}

func TestBuildBwrapArgs_NoProxyIsAlwaysLocalOnly(t *testing.T) {
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{Allow: []string{"PATH"}},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--setenv NO_PROXY 127.0.0.1,localhost") {
		t.Errorf("NO_PROXY should always be 127.0.0.1,localhost; args: %v", args)
	}
}

// Every proxy variable is set in both spellings: curl ignores uppercase
// HTTP_PROXY and wget reads only lowercase. ALL_PROXY is the SOCKS5 face of
// the same bridge port, with socks5h so the client sends hostnames.
func TestBuildBwrapArgs_ProxyEnv(t *testing.T) {
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{Allow: []string{"PATH"}},
	}
	opts := makeOpts(t)
	opts.ProxyPort = "4242"
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--setenv" {
			got[args[i+1]] = args[i+2]
		}
	}
	want := map[string]string{
		"HTTP_PROXY":  "http://127.0.0.1:4242",
		"HTTPS_PROXY": "http://127.0.0.1:4242",
		"ALL_PROXY":   "socks5h://127.0.0.1:4242",
		"NO_PROXY":    "127.0.0.1,localhost",
	}
	for k, v := range want {
		for _, name := range []string{k, strings.ToLower(k)} {
			if got[name] != v {
				t.Errorf("%s = %q, want %q", name, got[name], v)
			}
		}
	}
}

// The injected proxy variables come after the allow pass-through and the
// profile's overwrites, so a host value forwarded by an allow glob (e.g. a
// corporate http_proxy that is unreachable from the sandbox) cannot win.
func TestBuildBwrapArgs_ProxyEnvBeatsOverwrite(t *testing.T) {
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{Allow: []string{"PATH"}},
	}
	opts := makeOpts(t)
	opts.EnvOverwrites = map[string]string{"all_proxy": "socks5://corp:1080"}
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	last := ""
	for i := 0; i+2 < len(args); i++ {
		if args[i] == "--setenv" && args[i+1] == "all_proxy" {
			last = args[i+2]
		}
	}
	if last != "socks5h://127.0.0.1:3128" {
		t.Errorf("last all_proxy = %q, want the bridge", last)
	}
}

func TestBuildBwrapArgs_RWFile(t *testing.T) {
	// A plain file (e.g. $HOME/.claude.json) must be bind-mounted directly
	// without MkdirAll, which would fail with "not a directory".
	dir := t.TempDir()
	filePath := dir + "/config.json"
	if err := os.WriteFile(filePath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: policy.Mounts(filePath),
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs returned error for file rw path: %v", err)
	}

	joined := strings.Join(args, " ")
	want := "--bind " + filePath + " " + filePath
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

// A missing file: true source is created as an empty file the user alone can
// read and write, never a directory (which breaks the tool outside pshield too).
func TestBuildBwrapArgs_RWFileCreatedMissing(t *testing.T) {
	token := filepath.Join(t.TempDir(), ".vault-token")
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: token, Sandbox: token, File: true}},
	}}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	info, err := os.Lstat(token)
	if err != nil {
		t.Fatalf("not created: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != 0 {
		t.Errorf("created %v, size %d; want an empty regular file, mode 0600", info.Mode(), info.Size())
	}
	if want := "--bind " + token + " " + token; !strings.Contains(strings.Join(args, " "), want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

// initial: is what a created file starts with (Claude rejects an empty JSON
// config), and never replaces an existing file's content.
func TestBuildBwrapArgs_RWFileInitial(t *testing.T) {
	dir := t.TempDir()
	created := filepath.Join(dir, "new.json")
	existing := filepath.Join(dir, "old.json")
	if err := os.WriteFile(existing, []byte(`{"kept":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RW: []policy.Mount{
		{Host: created, Sandbox: created, File: true, Initial: "{}\n"},
		{Host: existing, Sandbox: existing, File: true, Initial: "{}\n"},
	}}}
	if _, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil); err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	if got, _ := os.ReadFile(created); string(got) != "{}\n" {
		t.Errorf("created with %q, want the initial content", got)
	}
	if got, _ := os.ReadFile(existing); string(got) != `{"kept":true}` {
		t.Errorf("existing file changed to %q", got)
	}
}

func TestBuildBwrapArgs_RWFileKeepsExisting(t *testing.T) {
	token := filepath.Join(t.TempDir(), ".vault-token")
	if err := os.WriteFile(token, []byte("s.secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: token, Sandbox: token, File: true}},
	}}
	if _, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil); err != nil {
		t.Fatalf("BuildBwrapArgs: %v", err)
	}
	if got, _ := os.ReadFile(token); string(got) != "s.secret" {
		t.Errorf("existing file changed to %q", got)
	}
}

// The directory an older pshield made for the missing file is refused, with
// a message saying to remove it, rather than mounted where a file belongs.
func TestBuildBwrapArgs_RWFileRefusesDirectory(t *testing.T) {
	token := filepath.Join(t.TempDir(), ".vault-token")
	if err := os.Mkdir(token, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: token, Sandbox: token, File: true}},
	}}
	_, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("err = %v, want a directory refusal", err)
	}
}

// A dangling symlink planted at the path must not steer the creation: the
// target would then be mounted read-write, a file anywhere the user can write.
func TestBuildBwrapArgs_RWFileRefusesDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "planted")
	token := filepath.Join(dir, ".vault-token")
	if err := os.Symlink(target, token); err != nil {
		t.Fatal(err)
	}
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{
		RW: []policy.Mount{{Host: token, Sandbox: token, File: true}},
	}}
	if _, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil); err == nil {
		t.Error("a dangling symlink was accepted")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Errorf("the symlink's target %s was created", target)
	}
}

func TestBuildBwrapArgs_RemapRO(t *testing.T) {
	// A {host, sandbox} remap must bind the host source at a different
	// destination inside the sandbox (--ro-bind SRC DST with SRC != DST).
	dir := t.TempDir()
	hostFile := dir + "/agent-gh"
	if err := os.WriteFile(hostFile, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	sandboxPath := "/home/tool/.config/gh" // arbitrary distinct destination

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RO: []policy.Mount{{Host: hostFile, Sandbox: sandboxPath}},
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs error: %v", err)
	}
	joined := strings.Join(args, " ")
	want := "--ro-bind " + hostFile + " " + sandboxPath
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
	// The host path must NOT appear as its own destination (no same-path bind).
	if strings.Contains(joined, "--ro-bind "+hostFile+" "+hostFile) {
		t.Errorf("remap must not bind host path onto itself; got: %v", args)
	}
}

func TestBuildBwrapArgs_RemapRWFile(t *testing.T) {
	dir := t.TempDir()
	hostFile := dir + "/creds"
	if err := os.WriteFile(hostFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sandboxPath := "/home/tool/.git-credentials"

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: []policy.Mount{{Host: hostFile, Sandbox: sandboxPath}},
		},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs error: %v", err)
	}
	want := "--bind " + hostFile + " " + sandboxPath
	if !strings.Contains(strings.Join(args, " "), want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

func TestBuildBwrapArgs_ROAppend(t *testing.T) {
	dir := t.TempDir()
	roPath := dir + "/ca-trust"
	if err := os.Mkdir(roPath, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.ROAppend = []string{roPath}

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs returned error: %v", err)
	}

	joined := strings.Join(args, " ")
	want := "--ro-bind " + roPath + " " + roPath
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

func TestBuildBwrapArgs_RWAppend(t *testing.T) {
	dir := t.TempDir()
	rwPath := dir + "/shared-cache"
	if err := os.Mkdir(rwPath, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.RWAppend = []string{rwPath}

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs returned error: %v", err)
	}

	joined := strings.Join(args, " ")
	want := "--bind " + rwPath + " " + rwPath
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

func TestBuildBwrapArgs_AppendAfterPolicyMounts(t *testing.T) {
	// Verify that defaults append paths appear after per-policy mounts in the args.
	dir := t.TempDir()
	policyPath := dir + "/policy-ro"
	appendPath := dir + "/defaults-ro"
	if err := os.Mkdir(policyPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(appendPath, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RO: policy.Mounts(policyPath),
		},
	}
	opts := makeOpts(t)
	opts.ROAppend = []string{appendPath}

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatalf("BuildBwrapArgs returned error: %v", err)
	}

	joined := strings.Join(args, " ")
	policyIdx := strings.Index(joined, "--ro-bind "+policyPath)
	appendIdx := strings.Index(joined, "--ro-bind "+appendPath)
	if policyIdx == -1 {
		t.Errorf("policy ro path %q not found in args: %v", policyPath, args)
	}
	if appendIdx == -1 {
		t.Errorf("defaults ro_append path %q not found in args: %v", appendPath, args)
	}
	if policyIdx > appendIdx {
		t.Errorf("expected policy mount before defaults append mount; policy at %d, append at %d", policyIdx, appendIdx)
	}
}

// A source with a symlink in it is bound by its resolved path, the one the
// mount checks inspected, so a link changed afterwards cannot redirect the
// mount. The destination stays as written, for every kind of mount.
func TestBuildBwrapArgs_BindsResolvedSource(t *testing.T) {
	dir := realTempDir(t)
	real := dir + "/real"
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := dir + "/link"
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"/absent", dir+"/dangling"); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			RW: append(policy.Mounts(link, link+"/created"),
				policy.Mount{Host: link, Sandbox: "/home/tool/rw"}),
			RO: append(policy.Mounts(dir+"/lin*", dir+"/dangling"),
				policy.Mount{Host: link, Sandbox: "/home/tool/.config/gh"}),
			DevBind: policy.Mounts(link),
		},
	}
	opts := makeOpts(t)
	opts.RWAppend = []string{link}
	opts.ROAppend = []string{link}

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--bind " + real + " " + link,                      // rw, and rw_append
		"--bind " + real + "/created " + link + "/created", // rw, created through the link
		"--bind " + real + " /home/tool/rw",                // rw remap
		"--ro-bind " + real + " " + link,                   // ro glob match, and ro_append
		"--ro-bind " + real + " /home/tool/.config/gh",     // ro remap
		"--dev-bind " + real + " " + link,                  // dev_bind
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected %q in bwrap args; got: %v", want, args)
		}
	}
	if info, err := os.Stat(real + "/created"); err != nil || !info.IsDir() {
		t.Errorf("rw mount not created at its resolved path: %v", err)
	}
	for _, unwanted := range []string{"--bind " + link + " ", "--ro-bind " + link + " ", "--dev-bind " + link + " ", "dangling"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("unexpected %q in bwrap args; got: %v", unwanted, args)
		}
	}
	if n := strings.Count(joined, "--bind "+real+" "+link+" "); n != 2 {
		t.Errorf("rw and rw_append should each bind %s at %s, got %d binds: %v", real, link, n, args)
	}
}

// --- Share ---

func TestBuildBwrapArgs_ShareNet(t *testing.T) {
	cfg := &policy.Config{
		Share: []string{"net"},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", []string{"--flag"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	if strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net to be absent when share: [net]")
	}
	for _, v := range []string{"HTTP_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"} {
		if strings.Contains(joined, v) {
			t.Errorf("expected %s env injection to be skipped when share: [net]", v)
		}
	}
	if strings.Contains(joined, "/run/pshield/proxy.sock") {
		t.Error("expected proxy socket bind to be skipped when share: [net]")
	}
	if strings.Contains(joined, "pshield-bridge") {
		t.Error("expected pshield-bridge invocation to be skipped when share: [net]")
	}
	// Tool args still flow through to the real binary.
	if !strings.HasSuffix(joined, "/usr/bin/tool --flag") {
		t.Errorf("expected args to end with the real binary + tool args, got: %q", joined)
	}
	// Other unshares still apply.
	if !strings.Contains(joined, "--unshare-pid") {
		t.Error("expected --unshare-pid to remain when only net is shared")
	}
}

func TestBuildBwrapArgs_ShareNetWithKeepProxyEnv(t *testing.T) {
	cfg := &policy.Config{
		Share:   []string{"net"},
		Network: policy.NetworkConfig{KeepProxyEnvOnShareNet: true},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", []string{"--flag"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	if strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net to be absent when share: [net]")
	}
	if !strings.Contains(joined, "HTTP_PROXY") {
		t.Error("expected HTTP_PROXY env to be set when keep_proxy_env_on_share_net is true")
	}
	if !strings.Contains(joined, "/run/pshield/proxy.sock") {
		t.Error("expected proxy socket bind to remain when keep_proxy_env_on_share_net is true")
	}
	if !strings.Contains(joined, "pshield-bridge") {
		t.Error("expected pshield-bridge invocation to remain when keep_proxy_env_on_share_net is true")
	}
}

func TestBuildBwrapArgs_SharePid(t *testing.T) {
	cfg := &policy.Config{
		Share: []string{"pid"},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	// --unshare-net must always be present.
	if !strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net to always be present")
	}
	// --unshare-pid should be absent when share: [pid].
	if strings.Contains(joined, "--unshare-pid") {
		t.Error("expected --unshare-pid to be absent when share: [pid]")
	}
	// --unshare-uts should still be present.
	if !strings.Contains(joined, "--unshare-uts") {
		t.Error("expected --unshare-uts to be present")
	}
}

func TestBuildBwrapArgs_ShareUts(t *testing.T) {
	cfg := &policy.Config{
		Share: []string{"uts"},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	if !strings.Contains(joined, "--unshare-pid") {
		t.Error("expected --unshare-pid to be present")
	}
	if strings.Contains(joined, "--unshare-uts") {
		t.Error("expected --unshare-uts to be absent when share: [uts]")
	}
}

func TestBuildBwrapArgs_ShareMultiple(t *testing.T) {
	cfg := &policy.Config{
		Share: []string{"pid", "uts"},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	if !strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net to always be present")
	}
	if strings.Contains(joined, "--unshare-pid") {
		t.Error("expected --unshare-pid to be absent")
	}
	if strings.Contains(joined, "--unshare-uts") {
		t.Error("expected --unshare-uts to be absent")
	}
}

func TestBuildBwrapArgs_ShareIpc(t *testing.T) {
	cfg := &policy.Config{
		Share: []string{"ipc"},
	}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	if !strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net to always be present")
	}
	if !strings.Contains(joined, "--unshare-pid") {
		t.Error("expected --unshare-pid to be present")
	}
	if !strings.Contains(joined, "--unshare-uts") {
		t.Error("expected --unshare-uts to be present")
	}
	if strings.Contains(joined, "--unshare-ipc") {
		t.Error("expected --unshare-ipc to be absent when share: [ipc]")
	}
}

func TestBuildBwrapArgs_DefaultUnshareAll(t *testing.T) {
	cfg := &policy.Config{}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")

	for _, ns := range []string{"--unshare-net", "--unshare-pid", "--unshare-uts", "--unshare-ipc"} {
		if !strings.Contains(joined, ns) {
			t.Errorf("expected %s in default args", ns)
		}
	}
}

// --- DevBind ---

func TestBuildBwrapArgs_DevBind(t *testing.T) {
	dir := t.TempDir()
	devPath := dir + "/dri"
	if err := os.Mkdir(devPath, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			DevBind: policy.Mounts(devPath),
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	want := "--dev-bind " + devPath + " " + devPath
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

func TestBuildBwrapArgs_DevBind_SkipsMissing(t *testing.T) {
	cfg := &policy.Config{
		Filesystem: policy.FilesystemConfig{
			DevBind: policy.Mounts("/nonexistent/dev/path"),
		},
	}

	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--dev-bind") {
		t.Errorf("expected no --dev-bind for missing path; got: %v", args)
	}
}

// --- DBus Socket Bind Mounts ---

func TestBuildBwrapArgs_DBusSessionSocket(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	dir := t.TempDir()
	filteredSock := dir + "/session-bus"
	if err := os.WriteFile(filteredSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.DBusSessionSocket = filteredSock

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	want := "--bind " + filteredSock + " /run/user/1000/bus"
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
	// DBUS_SESSION_BUS_ADDRESS must be overridden to point at our filtered socket
	// so the sandbox always routes through xdg-dbus-proxy (even if the host uses
	// an abstract socket that would be unreachable after --unshare-net).
	if !strings.Contains(joined, "--setenv DBUS_SESSION_BUS_ADDRESS unix:path=/run/user/1000/bus") {
		t.Errorf("expected --setenv DBUS_SESSION_BUS_ADDRESS in bwrap args; got: %v", args)
	}
	// GIO_USE_PORTALS=1 must be set so xdg-open uses the D-Bus portal.
	if !strings.Contains(joined, "--setenv GIO_USE_PORTALS 1") {
		t.Errorf("expected --setenv GIO_USE_PORTALS 1 in bwrap args; got: %v", args)
	}
}

func TestBuildBwrapArgs_DBusSystemSocket(t *testing.T) {
	dir := t.TempDir()
	filteredSock := dir + "/system-bus"
	if err := os.WriteFile(filteredSock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.DBusSystemSocket = filteredSock

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	want := "--bind " + filteredSock + " /var/run/dbus/system_bus_socket"
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
}

// --- Loopback bridging ---

func TestBuildBwrapArgs_SandboxToHostDir(t *testing.T) {
	dir := t.TempDir()
	sandboxToHostDir := dir + "/sandbox_to_host"
	if err := os.Mkdir(sandboxToHostDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.SandboxToHostDirOnHost = sandboxToHostDir
	opts.SandboxToHostDirInSandbox = "/run/pshield/sandbox_to_host"

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	// Bind-mount of the host-side directory.
	want := "--bind " + sandboxToHostDir + " /run/pshield/sandbox_to_host"
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
	// --sandbox-to-host-dir flag to the bridge.
	if !strings.Contains(joined, "--sandbox-to-host-dir /run/pshield/sandbox_to_host") {
		t.Errorf("expected --sandbox-to-host-dir flag in bridge args; got: %v", args)
	}
}

func TestBuildBwrapArgs_HostToSandboxDir(t *testing.T) {
	dir := t.TempDir()
	hostToSandboxDir := dir + "/host_to_sandbox"
	if err := os.Mkdir(hostToSandboxDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.HostToSandboxDirOnHost = hostToSandboxDir
	opts.HostToSandboxDirInSandbox = "/run/pshield/host_to_sandbox"
	opts.HostToSandboxPorts = []int{3000, 5432}

	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	// Bind-mount of the host-side directory.
	want := "--bind " + hostToSandboxDir + " /run/pshield/host_to_sandbox"
	if !strings.Contains(joined, want) {
		t.Errorf("expected %q in bwrap args; got: %v", want, args)
	}
	// --host-to-sandbox-dir flag to the bridge.
	if !strings.Contains(joined, "--host-to-sandbox-dir /run/pshield/host_to_sandbox") {
		t.Errorf("expected --host-to-sandbox-dir flag in bridge args; got: %v", args)
	}
	// --host-to-sandbox-port flags.
	if !strings.Contains(joined, "--host-to-sandbox-port 3000") {
		t.Errorf("expected --host-to-sandbox-port 3000 in bridge args; got: %v", args)
	}
	if !strings.Contains(joined, "--host-to-sandbox-port 5432") {
		t.Errorf("expected --host-to-sandbox-port 5432 in bridge args; got: %v", args)
	}
}

func TestBuildBwrapArgs_NoForward(t *testing.T) {
	cfg := &policy.Config{}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	if strings.Contains(joined, "to-host") || strings.Contains(joined, "to-sandbox") {
		t.Errorf("expected no forward-related args when not configured; got: %v", args)
	}
}

func TestBuildBwrapArgs_EnvOverwrite(t *testing.T) {
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH"},
		},
	}
	opts := makeOpts(t)
	opts.EnvOverwrites = map[string]string{
		"npm_config_before": "2026-03-27",
	}
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--setenv npm_config_before 2026-03-27") {
		t.Errorf("expected --setenv npm_config_before in args; got: %v", args)
	}
}

func TestBuildBwrapArgs_EnvOverwriteWinsOverAllow(t *testing.T) {
	t.Setenv("FOO", "host-val")
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"FOO"},
		},
	}
	opts := makeOpts(t)
	opts.EnvOverwrites = map[string]string{"FOO": "override-val"}
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Find the last --setenv FOO value — overwrite should come after allow.
	var lastVal string
	for i, a := range args {
		if a == "--setenv" && i+2 < len(args) && args[i+1] == "FOO" {
			lastVal = args[i+2]
		}
	}
	if lastVal != "override-val" {
		t.Errorf("expected last --setenv FOO to be override-val, got %q", lastVal)
	}
}

func TestBuildBwrapArgs_EnvOverwriteEmpty(t *testing.T) {
	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH"},
		},
	}
	opts := makeOpts(t)
	// nil EnvOverwrites — should not add extra --setenv calls.
	args1, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	opts.EnvOverwrites = map[string]string{}
	args2, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(args1) != len(args2) {
		t.Errorf("empty EnvOverwrites should not change args length: %d vs %d", len(args1), len(args2))
	}
}

func TestBuildBwrapArgs_NoDBusSocket(t *testing.T) {
	cfg := &policy.Config{}
	args, err := BuildBwrapArgs(cfg, makeOpts(t), "/usr/bin/tool", nil)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(args, " ")
	// Should not contain any D-Bus related bind mounts.
	if strings.Contains(joined, "session-bus") || strings.Contains(joined, "system_bus_socket") {
		t.Errorf("expected no D-Bus bind mounts when not configured; got: %v", args)
	}
}

// --- Sandbox interface ---

func TestBwrapSandbox_Build(t *testing.T) {
	// Build resolves the bwrap binary via exec.LookPath, so unlike the pure
	// BuildBwrapArgs tests it needs bwrap actually installed. Per the unit-test
	// convention (no external processes), skip rather than fail when it is
	// absent; the full chain is exercised by `make test-integration`.
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed; skipping (covered by make test-integration)")
	}

	cfg := &policy.Config{
		Environment: policy.EnvironmentConfig{
			Allow: []string{"PATH"},
		},
	}
	opts := makeOpts(t)
	sb := New()

	cmd, err := sb.Build(cfg, opts, Command{
		Path: "/usr/bin/npm",
		Args: []string{"install"},
	})
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(cmd.Args, " ")
	if !strings.Contains(joined, "--unshare-net") {
		t.Error("expected --unshare-net in sandbox command")
	}
	if !strings.Contains(joined, "/usr/bin/npm") {
		t.Error("expected tool path in sandbox command")
	}
	if !strings.Contains(joined, "install") {
		t.Error("expected tool args in sandbox command")
	}
}

func TestBuildBwrapArgs_UDPSocket(t *testing.T) {
	cfg := &policy.Config{}
	opts := makeOpts(t)
	opts.UDPSockHost = "/run/user/1000/pshield/udp.sock"
	opts.UDPSockSandbox = "/run/pshield/udp.sock"
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--ro-bind /run/user/1000/pshield/udp.sock /run/pshield/udp.sock",
		"--udp-socket /run/pshield/udp.sock",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q: %v", want, args)
		}
	}

	// Without the service's socket the bridge gets no UDP relay.
	opts.UDPSockHost = ""
	args, _ = BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if strings.Contains(strings.Join(args, " "), "udp") {
		t.Errorf("udp args present without a socket: %v", args)
	}
}

// Every run shares the service's sockets, so they are bound read-only: a
// writable bind would let one tool chmod them and cut off every other run.
func TestBuildBwrapArgs_ServiceSocketsReadOnly(t *testing.T) {
	opts := makeOpts(t)
	opts.UDPSockHost = "/run/user/1000/pshield/udp.sock"
	opts.UDPSockSandbox = "/run/pshield/udp.sock"
	args, err := BuildBwrapArgs(&policy.Config{}, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	mounted := map[string]string{}
	for i := 0; i+2 < len(args); i++ {
		switch args[i] {
		case "--bind", "--bind-try", "--dev-bind", "--dev-bind-try", "--ro-bind", "--ro-bind-try":
			mounted[args[i+2]] = args[i]
			i += 2
		}
	}
	for _, dst := range []string{opts.ProxySockSandbox, opts.UDPSockSandbox} {
		if mounted[dst] != "--ro-bind" {
			t.Errorf("%s mounted with %q, want --ro-bind", dst, mounted[dst])
		}
	}
}

// Content files are bound after every other file mount, including ro_append,
// so they overlay a file inside a ro-bound directory.
func TestBuildBwrapArgs_ContentFilesLast(t *testing.T) {
	etc := t.TempDir()
	cfg := &policy.Config{Filesystem: policy.FilesystemConfig{RO: policy.Mounts(etc)}}
	opts := makeOpts(t)
	opts.ROAppend = []string{etc}
	opts.ContentFiles = []ContentFile{{Host: "/run/x/0", Sandbox: etc + "/ssh_config"}}
	args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	content := strings.Index(joined, "--ro-bind /run/x/0 "+etc+"/ssh_config")
	if content < 0 || content < strings.LastIndex(joined, "--ro-bind "+etc+" "+etc) {
		t.Errorf("content bind missing or before the directory bind: %v", args)
	}
}

// PSHIELD=1 is the last variable set, so neither the host's value (passed
// through by allow) nor an overwrite can change it, with or without the
// bridge.
func TestBuildBwrapArgs_SetsPshieldLast(t *testing.T) {
	t.Setenv(policy.SandboxEnvVar, "0")
	for name, share := range map[string][]string{"bridge": nil, "share net": {"net"}} {
		cfg := &policy.Config{Share: share, Environment: policy.EnvironmentConfig{Allow: []string{"*"}}}
		opts := makeOpts(t)
		opts.EnvOverwrites = map[string]string{policy.SandboxEnvVar: "2"}
		args, err := BuildBwrapArgs(cfg, opts, "/usr/bin/npm", nil)
		if err != nil {
			t.Fatal(err)
		}
		last := -1
		for i := range args {
			if args[i] == "--setenv" {
				last = i
			}
			if args[i] == "--" {
				break
			}
		}
		if last < 0 || args[last+1] != policy.SandboxEnvVar || args[last+2] != "1" {
			t.Errorf("%s: last --setenv is not PSHIELD=1: %v", name, args)
		}
	}
}

// A run with a grant gets its action socket directory, read-only; others get
// nothing.
func TestBuildBwrapArgs_ActionsDir(t *testing.T) {
	opts := makeOpts(t)
	args, err := BuildBwrapArgs(&policy.Config{}, opts, "/bin/true", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "/run/pshield/actions") {
		t.Errorf("no grant, but the socket dir is mounted: %v", args)
	}
	opts.ActionsDirOnHost = t.TempDir()
	opts.ActionsDirInSandbox = "/run/pshield/actions"
	args, err = BuildBwrapArgs(&policy.Config{}, opts, "/bin/true", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := "--ro-bind " + opts.ActionsDirOnHost + " /run/pshield/actions"; !strings.Contains(strings.Join(args, " "), want) {
		t.Errorf("missing %q in %v", want, args)
	}
}
