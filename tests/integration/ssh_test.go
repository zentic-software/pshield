// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// SSH through the vendor ssh proxy tool (config/proxy/ssh.yaml): a real ssh
// client inside the sandbox, the generated /etc/ssh/ssh_config, and
// `pshield-bridge connect`. The mock upstream's port 2222 (mockSSHPort) only
// does the SSH identification exchange, which is enough to prove the client's
// bytes crossed pshield.

// newSSHEnv sets up a profile named ssh (the binary is the host's ssh) that
// enables the repository's ssh proxy tool and allows *.example.internal on the
// mock SSH port.
func newSSHEnv(t *testing.T) *env {
	t.Helper()
	return newSSHEnvWith(t, "proxy_tools: [ssh]", "", systemConfig{})
}

// newSSHEnvWith is newSSHEnv with the profile's proxy_tools line chosen by
// the caller (empty for none) and an optional rw mount (a workspace root).
func newSSHEnvWith(t *testing.T, proxyTools, rw string, sys systemConfig) *env {
	t.Helper()
	rwBlock := ""
	if rw != "" {
		rwBlock = "  rw:\n    - " + rw + "\n"
	}
	policy := fmt.Sprintf(`%s
filesystem:
  ro:
    - %s
%snetwork:
  allow:
    - "*.example.internal:%d"
environment:
  allow:
    - PATH
`, proxyTools, buildDir, rwBlock, mockSSHPort)
	e := newEnv(t, "ssh", policy, sys)
	src := filepath.Join(moduleRoot(), "config", "proxy", "ssh.yaml")
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(e.configDir, "proxy")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "ssh.yaml"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) runSSH(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return e.runSSHIn(t, "", args...)
}

// runSSHIn runs the ssh profile with cwd as its working directory.
func (e *env) runSSHIn(t *testing.T, cwd string, args ...string) (string, error) {
	t.Helper()
	return e.runWrap(t, runOpts{cwd: cwd}, append([]string{"--config-dir", e.configDir, "--bridge-binary", bridgeBin, "run", "ssh"}, args...)...)
}

// sshOpts keep a test ssh non-interactive and stateless.
var sshOpts = []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
	"-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-p", strconv.Itoa(mockSSHPort)}

// ssh -G prints the effective configuration without connecting: the
// ProxyCommand from the proxy tool is in force inside the sandbox.
func TestSSH_ConfigHasProxyCommand(t *testing.T) {
	e := newSSHEnv(t)
	out, err := e.runSSH(t, "-G", "node1.example.internal")
	if err != nil {
		t.Fatalf("ssh -G: %v\n%s", err, out)
	}
	if want := "proxycommand " + bridgeBin + " connect"; !strings.Contains(out, want) {
		t.Errorf("ssh -G output lacks %q:\n%s", want, out)
	}
}

// A real ssh connection travels ProxyCommand → pshield-bridge connect →
// pshield-service → upstream: the mock SSH endpoint receives the client's
// identification line, and the connection is logged under the allow entry.
func TestSSH_ConnectsThroughPshield(t *testing.T) {
	e := newSSHEnv(t)
	host := "node1.example.internal"
	sshBanners.Delete(host)
	// The exchange stops after the identification lines, so ssh fails.
	out, err := e.runSSH(t, append(sshOpts, host, "true")...)
	if err == nil {
		t.Fatalf("ssh succeeded against a mock with no key exchange:\n%s", out)
	}
	deadline := time.Now().Add(5 * time.Second)
	var banner string
	for time.Now().Before(deadline) {
		if v, ok := sshBanners.Load(host); ok {
			banner = v.(string)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Fatalf("mock SSH endpoint got no client identification (got %q); ssh output:\n%s", banner, out)
	}
	e.waitLog(t,
		"ALLOWED tool=ssh",
		fmt.Sprintf(`host=%s:%d proto=tcp rule="*.example.internal:%d" route=upstream`, host, mockSSHPort, mockSSHPort),
		"CLOSED tool=ssh",
	)
}

// A host without an allow entry is refused by policy, and ssh shows why.
func TestSSH_BlockedHost(t *testing.T) {
	e := newSSHEnv(t)
	out, err := e.runSSH(t, append(sshOpts, "evil.example.com", "true")...)
	if err == nil {
		t.Fatalf("ssh to a blocked host succeeded:\n%s", out)
	}
	if want := fmt.Sprintf("evil.example.com:%d blocked by policy", mockSSHPort); !strings.Contains(out, want) {
		t.Errorf("ssh output lacks %q:\n%s", want, out)
	}
	e.logContains(t, fmt.Sprintf("host=evil.example.com:%d detail=not_in_allowlist", mockSSHPort))
}

// A registered workspace can enable proxy tools for one project: append adds
// to the profile's list, overwrite replaces it (here a list naming a tool
// that does not exist, which would otherwise fail the run), and a commands:
// rule enables them for matching invocations only. Without the workspace the
// profile has no ProxyCommand at all.
func TestSSH_WorkspaceProxyTools(t *testing.T) {
	want := "proxycommand " + bridgeBin + " connect"
	for _, tc := range []struct {
		name, profileTools, workspace string
	}{
		{"append", "", "append:\n  proxy_tools: [ssh]\n"},
		{"overwrite", "proxy_tools: [no-such-tool]", "overwrite:\n  proxy_tools: [ssh]\n"},
		{"command rule", "", "commands:\n  - match: \"ssh -G **\"\n    append:\n      proxy_tools: [ssh]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wsRoot := t.TempDir()
			e := newSSHEnvWith(t, tc.profileTools, wsRoot, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})

			// Outside the workspace: the profile alone (none, or a broken list).
			out, err := e.runSSHIn(t, t.TempDir(), "-G", "node1.example.internal")
			if tc.profileTools == "" && (err != nil || strings.Contains(out, want)) {
				t.Fatalf("without the workspace: err=%v, ProxyCommand present=%v\n%s", err, strings.Contains(out, want), out)
			}
			if tc.profileTools != "" && (err == nil || !strings.Contains(out, "no-such-tool")) {
				t.Fatalf("a missing proxy tool should fail the run: err=%v\n%s", err, out)
			}

			withWorkspace(t, e, wsRoot, tc.workspace)
			out, err = e.runSSHIn(t, wsRoot, "-G", "node1.example.internal")
			if err != nil || !strings.Contains(out, want) {
				t.Fatalf("in the workspace: err=%v, want %q in:\n%s", err, want, out)
			}
		})
	}
}

// overwrite: proxy_tools: [] turns off a tool the profile enables.
func TestSSH_WorkspaceClearsProxyTools(t *testing.T) {
	want := "proxycommand " + bridgeBin + " connect"
	wsRoot := t.TempDir()
	e := newSSHEnvWith(t, "proxy_tools: [ssh]", wsRoot, systemConfig{PwdAllow: []string{wsRoot}, Workspaces: []string{wsRoot}})
	withWorkspace(t, e, wsRoot, "overwrite:\n  proxy_tools: []\n")

	if out, err := e.runSSHIn(t, t.TempDir(), "-G", "node1.example.internal"); err != nil || !strings.Contains(out, want) {
		t.Fatalf("outside the workspace the profile's tool applies: err=%v\n%s", err, out)
	}
	out, err := e.runSSHIn(t, wsRoot, "-G", "node1.example.internal")
	if err != nil || strings.Contains(out, want) {
		t.Fatalf("in the workspace proxy_tools: [] should remove the ProxyCommand: err=%v\n%s", err, out)
	}
}
