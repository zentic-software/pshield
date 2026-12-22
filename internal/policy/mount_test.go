// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package policy

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMountUnmarshal_Scalar(t *testing.T) {
	var fs FilesystemConfig
	if err := yaml.Unmarshal([]byte("ro:\n  - /etc/hosts\n"), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(fs.RO) != 1 {
		t.Fatalf("ro = %v, want 1 entry", fs.RO)
	}
	if fs.RO[0].Host != "/etc/hosts" || fs.RO[0].Sandbox != "/etc/hosts" {
		t.Errorf("scalar mount = %+v, want host==sandbox==/etc/hosts", fs.RO[0])
	}
	if fs.RO[0].IsRemap() {
		t.Error("scalar mount should not be a remap")
	}
}

func TestMountUnmarshal_HostSandbox(t *testing.T) {
	y := "ro:\n  - host: /host/agent-gh\n    sandbox: /home/tool/.config/gh\n"
	var fs FilesystemConfig
	if err := yaml.Unmarshal([]byte(y), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	m := fs.RO[0]
	if m.Host != "/host/agent-gh" || m.Sandbox != "/home/tool/.config/gh" {
		t.Errorf("remap = %+v", m)
	}
	if !m.IsRemap() {
		t.Error("distinct host/sandbox should report IsRemap")
	}
}

func TestMountUnmarshal_SandboxDefaultsToHost(t *testing.T) {
	var fs FilesystemConfig
	if err := yaml.Unmarshal([]byte("rw:\n  - host: /data\n"), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if fs.RW[0].Host != "/data" || fs.RW[0].Sandbox != "/data" {
		t.Errorf("mount = %+v, want sandbox defaulted to host", fs.RW[0])
	}
}

func TestMountUnmarshal_MissingHost(t *testing.T) {
	var fs FilesystemConfig
	err := yaml.Unmarshal([]byte("ro:\n  - sandbox: /only/dest\n"), &fs)
	if err == nil || !strings.Contains(err.Error(), "host is required") {
		t.Fatalf("expected host-required error, got %v", err)
	}
}

func TestMountUnmarshal_UnknownKey(t *testing.T) {
	var fs FilesystemConfig
	err := yaml.Unmarshal([]byte("ro:\n  - host: /a\n    id_map: true\n"), &fs)
	if err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Fatalf("expected unknown-key error, got %v", err)
	}
}

func TestMountUnmarshal_BadType(t *testing.T) {
	var fs FilesystemConfig
	err := yaml.Unmarshal([]byte("ro:\n  - [a, b]\n"), &fs)
	if err == nil {
		t.Fatal("expected error for sequence mount entry")
	}
}

func TestMountUnmarshal_Content(t *testing.T) {
	y := `ro:
  - sandbox: /etc/ssh/ssh_config
    mode: prepend
    content: |
      Host *
          ProxyCommand {{ connect }} %h %p
  - sandbox: /etc/motd
    mode: replace
    content: "hi\n"
  - host: /etc/other
    sandbox: /etc/merged
    mode: append
    content: "x"
  - sandbox: /home/u/.codex/.env
    mode: append
    if_exists: true
    content: "y"
`
	var fs FilesystemConfig
	if err := yaml.Unmarshal([]byte(y), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []Mount{
		{Host: "/etc/ssh/ssh_config", Sandbox: "/etc/ssh/ssh_config", IsContent: true, Mode: ContentPrepend,
			Content: "Host *\n    ProxyCommand {{ connect }} %h %p\n"},
		{Sandbox: "/etc/motd", IsContent: true, Mode: ContentReplace, Content: "hi\n"},
		{Host: "/etc/other", Sandbox: "/etc/merged", IsContent: true, Mode: ContentAppend, Content: "x"},
		{Host: "/home/u/.codex/.env", Sandbox: "/home/u/.codex/.env", IsContent: true, Mode: ContentAppend,
			Content: "y", IfExists: true},
	}
	for i, w := range want {
		if fs.RO[i] != w {
			t.Errorf("ro[%d] = %+v, want %+v", i, fs.RO[i], w)
		}
	}
}

func TestMountUnmarshal_ContentInvalid(t *testing.T) {
	cases := []struct {
		yaml, wantErr string
	}{
		{"ro:\n  - sandbox: /a\n    content: x\n", "explicit mode"},
		{"ro:\n  - sandbox: /a\n    mode: merge\n    content: x\n", "mode \"merge\" is invalid"},
		{"ro:\n  - content: x\n    mode: replace\n", "sandbox is required"},
		{"ro:\n  - host: /b\n    sandbox: /a\n    mode: replace\n    content: x\n", "host is not used"},
		{"ro:\n  - sandbox: /etc/*.conf\n    mode: replace\n    content: x\n", "globs are not allowed"},
		{"ro:\n  - sandbox: /a\n    mode: replace\n    content: '{{ nope }}'\n", "content template"},
		{"ro:\n  - host: /a\n    mode: replace\n", "mode is only valid together with content"},
		{"ro:\n  - sandbox: /a\n    mode: replace\n    if_exists: true\n    content: x\n", "if_exists is not used with mode: replace"},
		{"ro:\n  - host: /a\n    if_exists: true\n", "if_exists is only valid together with content"},
	}
	for _, c := range cases {
		var fs FilesystemConfig
		err := yaml.Unmarshal([]byte(c.yaml), &fs)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%q: err = %v, want containing %q", c.yaml, err, c.wantErr)
		}
	}
}

func TestCheckMountKinds_ContentROOnly(t *testing.T) {
	m := Mount{Sandbox: "/a", IsContent: true, Mode: ContentReplace}
	if err := CheckMountKinds(FilesystemConfig{RO: []Mount{m}}); err != nil {
		t.Errorf("ro content mount rejected: %v", err)
	}
	for _, fs := range []FilesystemConfig{{RW: []Mount{m}}, {DevBind: []Mount{m}}} {
		if err := CheckMountKinds(fs); err == nil {
			t.Errorf("content mount accepted outside ro: %+v", fs)
		}
	}
}

func TestRenderContent(t *testing.T) {
	p := ContentParams{Proxy: true, BridgeBinary: "/usr/local/bin/pshield-bridge", ProxyPort: "3128"}
	got, err := RenderContent("{{ connect }} %h %p|{{ proxy_url }}|{{ socks_url }}|{{ proxy_port }}", p)
	if err != nil {
		t.Fatal(err)
	}
	want := "/usr/local/bin/pshield-bridge connect %h %p|http://127.0.0.1:3128|socks5h://127.0.0.1:3128|3128"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// A path ssh's shell would split is quoted.
	p.BridgeBinary = "/opt/my tools/pshield-bridge"
	if got, _ := RenderContent("{{ connect }}", p); got != `'/opt/my tools/pshield-bridge' connect` {
		t.Errorf("quoted connect = %q", got)
	}

	// Without the bridge, proxy functions report ErrNoProxy; others still work.
	p.Proxy = false
	if _, err := RenderContent("{{ connect }}", p); err != ErrNoProxy {
		t.Errorf("err = %v, want ErrNoProxy", err)
	}
	if got, err := RenderContent("static", p); err != nil || got != "static" {
		t.Errorf("static content = %q, %v", got, err)
	}
}

func TestMountUnmarshal_File(t *testing.T) {
	var fs FilesystemConfig
	y := "rw:\n  - host: $HOME/.vault-token\n    file: true\n  - host: /a\n    sandbox: /b\n    file: true\n"
	if err := yaml.Unmarshal([]byte(y), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := []Mount{
		{Host: "$HOME/.vault-token", Sandbox: "$HOME/.vault-token", File: true},
		{Host: "/a", Sandbox: "/b", File: true},
	}
	for i, w := range want {
		if fs.RW[i] != w {
			t.Errorf("rw[%d] = %+v, want %+v", i, fs.RW[i], w)
		}
	}
}

func TestMountUnmarshal_FileInvalid(t *testing.T) {
	cases := []struct {
		yaml, wantErr string
	}{
		{"rw:\n  - host: $HOME/.tokens/*\n    file: true\n", "globs are not allowed"},
		{"ro:\n  - sandbox: /a\n    mode: replace\n    content: x\n    file: true\n", "do not combine"},
		{"rw:\n  - host: /a\n    file: yes-please\n", "cannot unmarshal"},
		{"rw:\n  - host: /a\n    initial: x\n", "only valid together with file: true"},
		{"rw:\n  - host: /a\n    file: true\n    initial: '" + strings.Repeat("x", MaxInitial+1) + "'\n", "over"},
	}
	for _, c := range cases {
		var fs FilesystemConfig
		err := yaml.Unmarshal([]byte(c.yaml), &fs)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("%q: err = %v, want containing %q", c.yaml, err, c.wantErr)
		}
	}
}

func TestCheckMountKinds_FileRWOnly(t *testing.T) {
	m := Mount{Host: "/a", Sandbox: "/a", File: true}
	if err := CheckMountKinds(FilesystemConfig{RW: []Mount{m}}); err != nil {
		t.Errorf("rw file mount rejected: %v", err)
	}
	for _, fs := range []FilesystemConfig{{RO: []Mount{m}}, {DevBind: []Mount{m}}} {
		if err := CheckMountKinds(fs); err == nil || !strings.Contains(err.Error(), "only valid under filesystem.rw") {
			t.Errorf("file mount outside rw: err = %v", err)
		}
	}
}

func TestMountUnmarshal_FileInitial(t *testing.T) {
	var fs FilesystemConfig
	y := "rw:\n  - host: $HOME/.claude.json\n    file: true\n    initial: \"{}\\n\"\n"
	if err := yaml.Unmarshal([]byte(y), &fs); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := Mount{Host: "$HOME/.claude.json", Sandbox: "$HOME/.claude.json", File: true, Initial: "{}\n"}
	if fs.RW[0] != want {
		t.Errorf("rw[0] = %+v, want %+v", fs.RW[0], want)
	}
}
