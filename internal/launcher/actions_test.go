// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/workspace"
)

// startBroker serves one script as the action "a" from a temp workspace and
// returns the broker and its socket.
func startBroker(t *testing.T, script string, mod func(*workspace.Action)) (*actionBroker, string) {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "a.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	a := &workspace.Action{Run: workspace.HookArgv{p}}
	if mod != nil {
		mod(a)
	}
	// A short path: unix socket names are limited to 108 bytes.
	dir, err := os.MkdirTemp("", "act")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck
	sock := filepath.Join(dir, "s")
	b, err := startActionBroker(sock, &actionBroker{
		root: root, tool: "claude", runID: "run1",
		actions:  map[string]*workspace.Action{"a": a},
		approved: func(string) (string, []string, error) { return root, nil, nil },
		grace:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b, sock
}

// actionCall is a client whose descriptors are pipes the test holds.
type actionCall struct {
	conn   *net.UnixConn
	stdin  *os.File
	stdout *os.File
	stderr *os.File
}

func dialAction(t *testing.T, sock string, req actionRequest) *actionCall {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() }) //nolint:errcheck
	var ends [6]*os.File
	for i := 0; i < 3; i++ {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		ends[2*i], ends[2*i+1] = r, w
	}
	rights := syscall.UnixRights(int(ends[0].Fd()), int(ends[3].Fd()), int(ends[5].Fd()))
	if _, _, err := conn.WriteMsgUnix([]byte{0}, rights, nil); err != nil {
		t.Fatal(err)
	}
	ends[0].Close() //nolint:errcheck
	ends[3].Close() //nolint:errcheck
	ends[5].Close() //nolint:errcheck
	data, _ := json.Marshal(req)
	if _, err := conn.Write(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	return &actionCall{conn: conn, stdin: ends[1], stdout: ends[2], stderr: ends[4]}
}

func (c *actionCall) reply(t *testing.T) actionReply {
	t.Helper()
	c.conn.SetReadDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	line, err := bufio.NewReader(c.conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var r actionReply
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (c *actionCall) finish(t *testing.T) (code int, stdout, stderr string) {
	t.Helper()
	c.stdin.Close() //nolint:errcheck
	r := c.reply(t)
	if r.Error != "" || r.Exit == nil {
		t.Fatalf("reply = %+v", r)
	}
	out, _ := io.ReadAll(c.stdout)
	errOut, _ := io.ReadAll(c.stderr)
	return *r.Exit, string(out), string(errOut)
}

func TestBroker_RunsWithExactArgsAndExitCode(t *testing.T) {
	_, sock := startBroker(t, `for a in "$@"; do printf '[%s]\n' "$a"; done; echo oops >&2; exit 7`, nil)
	code, out, errOut := dialAction(t, sock, actionRequest{Op: "run", Action: "a", Args: []string{"a b", "", "*", "--help", "$(id)"}}).finish(t)
	if code != 7 {
		t.Errorf("code = %d", code)
	}
	if want := "[a b]\n[]\n[*]\n[--help]\n[$(id)]\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
	if errOut != "oops\n" {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestBroker_ForwardsStdin(t *testing.T) {
	_, sock := startBroker(t, `cat`, nil)
	c := dialAction(t, sock, actionRequest{Op: "run", Action: "a"})
	if _, err := c.stdin.WriteString("from the sandbox\n"); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := c.finish(t); code != 0 || out != "from the sandbox\n" {
		t.Errorf("code=%d stdout=%q", code, out)
	}
}

func TestBroker_RunsInWorkspaceRootWithRunEnv(t *testing.T) {
	b, sock := startBroker(t, `pwd; echo "$PSHIELD_ACTION $PSHIELD_TOOL $PSHIELD_RUN"; echo "$PSHIELD_PROJECT_ROOT"; echo "[$PSHIELD]"; echo "$FIXED"`, func(a *workspace.Action) {
		a.Env = map[string]string{"FIXED": "v"}
	})
	t.Setenv("PSHIELD", "1")
	_, out, _ := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).finish(t)
	want := b.root + "\na claude run1\n" + b.root + "\n[]\nv\n"
	if out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

// The caller's environment must not reach the action: BASH_ENV, PATH and the
// like would run the sandboxed tool's code on the host.
func TestSec_BrokerIgnoresCallerEnv(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	evil := filepath.Join(dir, "evil.sh")
	if err := os.WriteFile(evil, []byte("touch "+marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	p := filepath.Join(root, "a.sh")
	if err := os.WriteFile(p, []byte("#!/bin/bash\necho \"[$CALLER]\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := os.MkdirTemp("", "act")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(s) //nolint:errcheck
	b, err := startActionBroker(filepath.Join(s, "s"), &actionBroker{
		root: root, tool: "t", runID: "r",
		actions:  map[string]*workspace.Action{"a": {Run: workspace.HookArgv{p}}},
		approved: func(string) (string, []string, error) { return root, nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	c := dialAction(t, filepath.Join(s, "s"), actionRequest{Op: "run", Action: "a", Env: []string{
		"BASH_ENV=" + evil, "PATH=" + dir, "CALLER=leaked", "LD_PRELOAD=" + evil,
	}})
	code, out, errOut := c.finish(t)
	if code != 0 || out != "[]\n" {
		t.Errorf("code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("BASH_ENV from the sandbox ran code outside it")
	}
}

func TestBroker_PassCallerEnv(t *testing.T) {
	// The host's own proxy settings stay; the sandbox's name its bridge.
	t.Setenv("HTTP_PROXY", "host-proxy")
	t.Setenv("https_proxy", "host-https")
	_, sock := startBroker(t, `echo "$CALLER|$HTTP_PROXY|$https_proxy|$PSHIELD|$PSHIELD_FOO|$PSHIELD_ACTION|$FIXED"`, func(a *workspace.Action) {
		a.PassCallerEnv = true
		a.Env = map[string]string{"FIXED": "config"}
	})
	_, out, _ := dialAction(t, sock, actionRequest{Op: "run", Action: "a", Env: []string{
		"CALLER=yes", "HTTP_PROXY=http://127.0.0.1:3128", "https_proxy=x", "PSHIELD=1",
		"PSHIELD_FOO=x", "PSHIELD_ACTION=forged", "FIXED=caller", "not-an-entry", "=x",
	}}).finish(t)
	if want := "yes|host-proxy|host-https|||a|config\n"; out != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

func TestBroker_RefusesWhatWasNotGranted(t *testing.T) {
	_, sock := startBroker(t, `true`, nil)
	if r := dialAction(t, sock, actionRequest{Op: "run", Action: "other"}).reply(t); !strings.Contains(r.Error, "not granted") {
		t.Errorf("reply = %+v", r)
	}
	if r := dialAction(t, sock, actionRequest{Op: "nope"}).reply(t); !strings.Contains(r.Error, "unknown request") {
		t.Errorf("reply = %+v", r)
	}
}

func TestBroker_RefusesARunWithoutItsDescriptors(t *testing.T) {
	_, sock := startBroker(t, `true`, nil)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()                                                         //nolint:errcheck
	conn.Write(append([]byte{0}, []byte(`{"op":"run","action":"a"}`+"\n")...)) //nolint:errcheck
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))                      //nolint:errcheck
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil || !strings.Contains(string(line), "expected stdin") {
		t.Errorf("reply %q, err %v", line, err)
	}
}

func TestBroker_RejectsMalformedRequest(t *testing.T) {
	_, sock := startBroker(t, `true`, nil)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()                                    //nolint:errcheck
	conn.Write([]byte("\x00not json\n"))                  //nolint:errcheck
	conn.SetReadDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil || !strings.Contains(string(line), "parse request") {
		t.Errorf("reply %q, err %v", line, err)
	}
}

// waitGone waits for the process whose PID the action wrote to pidFile, and
// for it to die.
func waitGone(t *testing.T, pidFile string) {
	t.Helper()
	var pid int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(pidFile)
		if err == nil && len(strings.TrimSpace(string(data))) > 0 {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatalf("the action never wrote %s", pidFile)
	}
	for time.Now().Before(deadline) {
		if _, err := sandbox.ReadProcID(pid); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("process %d is still running", pid)
}

// sleeper records a child's PID and waits: the child is in the action's tree.
func sleeper(pidFile string) string {
	return `sleep 300 & echo $! > ` + pidFile + `; wait`
}

func TestBroker_DisconnectStopsTheTree(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	_, sock := startBroker(t, sleeper(pidFile), nil)
	c := dialAction(t, sock, actionRequest{Op: "run", Action: "a"})
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.conn.Close() //nolint:errcheck
	waitGone(t, pidFile)
}

func TestBroker_TimeoutStopsTheAction(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	_, sock := startBroker(t, sleeper(pidFile), func(a *workspace.Action) { a.Timeout = "1s" })
	r := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).reply(t)
	if r.Exit == nil || *r.Exit == 0 {
		t.Errorf("reply = %+v", r)
	}
	waitGone(t, pidFile)
}

func TestBroker_CloseStopsRunningActions(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	b, sock := startBroker(t, sleeper(pidFile), nil)
	dialAction(t, sock, actionRequest{Op: "run", Action: "a"})
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan struct{})
	go func() { b.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
	waitGone(t, pidFile)
	if _, err := net.Dial("unix", sock); err == nil {
		t.Error("the socket still accepts connections")
	}
}

// A connection that never sends its request does not delay the end of the run.
func TestBroker_CloseDoesNotWaitForIdleConnection(t *testing.T) {
	b, sock := startBroker(t, `true`, nil)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	time.Sleep(50 * time.Millisecond)
	began := time.Now()
	b.Close()
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("Close took %s", d)
	}
}

// A script that ignores SIGTERM is killed after the grace period.
func TestBroker_KillsWhatIgnoresTerm(t *testing.T) {
	_, sock := startBroker(t, `trap '' TERM; while :; do sleep 0.05; done`, func(a *workspace.Action) { a.Timeout = "1s" })
	r := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).reply(t)
	if r.Exit == nil || *r.Exit != 128+int(syscall.SIGKILL) {
		t.Errorf("reply = %+v", r)
	}
}

func TestActionsClient_ListAndErrors(t *testing.T) {
	_, sock := startBroker(t, `true`, nil)
	if code := actionsClient(sock, []string{"list"}); code != 0 {
		t.Errorf("list: code = %d", code)
	}
	if code := actionsClient(sock, []string{"bogus"}); code != actionFailed {
		t.Errorf("bogus: code = %d", code)
	}
	if code := actionsClient(filepath.Join(t.TempDir(), "none"), nil); code != actionFailed {
		t.Errorf("no socket: code = %d", code)
	}
	if code := actionsClient(sock, []string{"run", "missing"}); code != actionFailed {
		t.Errorf("not granted: code = %d", code)
	}
}

// The real client in its own process: it hands over this process's stdio and
// returns the action's exit code.
func TestActionsClient_Run(t *testing.T) {
	if sock := os.Getenv("PSHIELD_TEST_ACTION_SOCK"); sock != "" {
		os.Exit(actionsClient(sock, append([]string{"run", "a"}, strings.Split(os.Getenv("PSHIELD_TEST_ACTION_ARGS"), ",")...)))
	}
	_, sock := startBroker(t, `cat; for a in "$@"; do echo "<$a>"; done; exit 3`, nil)
	cmd := exec.Command(os.Args[0], "-test.run=^TestActionsClient_Run$")
	cmd.Env = append(os.Environ(), "PSHIELD_TEST_ACTION_SOCK="+sock, "PSHIELD_TEST_ACTION_ARGS=--flag,two words")
	cmd.Stdin = strings.NewReader("piped\n")
	out, err := cmd.Output()
	var ee *exec.ExitError
	if e, ok := err.(*exec.ExitError); ok {
		ee = e
	}
	if ee == nil || ee.ExitCode() != 3 {
		t.Errorf("err = %v", err)
	}
	if want := "piped\n<--flag>\n<two words>\n"; string(out) != want {
		t.Errorf("stdout = %q, want %q", out, want)
	}
}

// actionFixture is a registered workspace with one shell action granted to
// every command.
func actionFixture(t *testing.T, body string) (configDir, root string, cfg *workspace.Config) {
	t.Helper()
	configDir, root = t.TempDir(), t.TempDir()
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("workspaces:\n  - "+root+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "s.sh"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".pshield"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "actions:\n  a:\n    run: [\"{locked:s.sh}\"]\nappend:\n  actions: [a]\n"
	if err := os.WriteFile(filepath.Join(root, ".pshield/config.yaml"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if cfg, err = workspace.LoadConfig(root); err != nil {
		t.Fatal(err)
	}
	return configDir, root, cfg
}

func TestCheckActions(t *testing.T) {
	configDir, root, cfg := actionFixture(t, "#!/bin/sh\necho hi\n")
	check := func() ([]string, bool) {
		t.Helper()
		d, err := policy.LoadDefaults(configDir)
		if err != nil {
			t.Fatal(err)
		}
		return checkActions(configDir, d, cfg, []string{"a"}, root, nil, "t")
	}
	if _, ok := check(); ok {
		t.Fatal("an unapproved action passed")
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	if warnings, ok := check(); !ok || len(warnings) != 0 {
		t.Fatalf("after approval: ok=%v warnings=%v", ok, warnings)
	}

	// An edit that keeps the line warns and launches.
	script := filepath.Join(root, "s.sh")
	edited := "#!/bin/sh\n" + workspace.ForwardLine("a") + "\necho edited\n"
	if err := os.WriteFile(script, []byte(edited), 0o755); err != nil {
		t.Fatal(err)
	}
	if warnings, ok := check(); !ok || len(warnings) != 1 || !strings.Contains(warnings[0], "s.sh has edits") {
		t.Errorf("edited: ok=%v warnings=%v", ok, warnings)
	}

	// An edit that loses the line, or the file, refuses the launch.
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho no line\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := check(); ok {
		t.Error("a script without the line launched")
	}
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if _, ok := check(); ok {
		t.Error("a deleted script launched")
	}

	if err := os.WriteFile(script, []byte(edited), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), append(mustRead(t, filepath.Join(configDir, "config.yaml")), []byte("workspace_actions: false\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := check(); ok {
		t.Error("workspace_actions: false did not refuse")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// startRealBroker serves the fixture's action through the real approval check.
func startRealBroker(t *testing.T, configDir, root string, cfg *workspace.Config) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "act")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck
	sock := filepath.Join(dir, "s")
	b, err := startActionBroker(sock, &actionBroker{
		root: root, tool: "t", runID: "r", actions: map[string]*workspace.Action{"a": cfg.Actions["a"]},
		approved: approvedAction(configDir, root, cfg),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return sock
}

// The whole approve, edit, approve loop against one running broker: edits
// never run, the caller is told, and a new approval needs no restart.
func TestBroker_ApprovedCopyRunsAndReapprovalNeedsNoRestart(t *testing.T) {
	configDir, root, cfg := actionFixture(t, "#!/bin/sh\necho version-1\n")
	sock := startRealBroker(t, configDir, root, cfg)

	if r := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).reply(t); !strings.Contains(r.Error, "not approved") {
		t.Fatalf("unapproved: %+v", r)
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	script := filepath.Join(root, "s.sh")
	if data := mustRead(t, script); !strings.Contains(string(data), workspace.ForwardLine("a")) {
		t.Fatalf("allow did not add the line:\n%s", data)
	}
	if _, out, errOut := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).finish(t); out != "version-1\n" || errOut != "" {
		t.Errorf("approved: stdout=%q stderr=%q", out, errOut)
	}

	edited := "#!/bin/sh\n" + workspace.ForwardLine("a") + "\necho version-2\n"
	if err := os.WriteFile(script, []byte(edited), 0o755); err != nil {
		t.Fatal(err)
	}
	_, out, errOut := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).finish(t)
	if out != "version-1\n" {
		t.Errorf("an unapproved edit ran: stdout=%q", out)
	}
	for _, want := range []string{"s.sh has edits that are not approved", "PSHIELD= s.sh", "actions allow"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr %q lacks %q", errOut, want)
		}
	}

	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("second allow: code = %d", code)
	}
	if _, out, errOut := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).finish(t); out != "version-2\n" || errOut != "" {
		t.Errorf("after re-approval: stdout=%q stderr=%q", out, errOut)
	}
	if entries, _ := os.ReadDir(filepath.Join(configDir, "actions")); len(entries) != 1 {
		t.Errorf("store roots: %v", entries)
	}
}

// Disabling actions applies to a run already going.
func TestBroker_DisabledMidRun(t *testing.T) {
	configDir, root, cfg := actionFixture(t, "#!/bin/sh\necho hi\n")
	sock := startRealBroker(t, configDir, root, cfg)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatal(code)
	}
	p := filepath.Join(configDir, "config.yaml")
	if err := os.WriteFile(p, append(mustRead(t, p), []byte("workspace_actions: false\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := dialAction(t, sock, actionRequest{Op: "run", Action: "a"}).reply(t); !strings.Contains(r.Error, "disabled") {
		t.Errorf("reply = %+v", r)
	}
}

// Approval puts the line above the first code, keeps the author's comments
// where they are, and does not add a second line.
func TestWorkspaceActions_AllowAddsTheLineOnce(t *testing.T) {
	body := "#!/bin/bash\n# Header.\n\nset -euo pipefail\necho body\n"
	configDir, root, _ := actionFixture(t, body)
	for i := 0; i < 2; i++ {
		if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
			t.Fatalf("allow %d: code = %d", i, code)
		}
	}
	got := string(mustRead(t, filepath.Join(root, "s.sh")))
	if n := strings.Count(got, workspace.ForwardLine("a")); n != 1 {
		t.Errorf("%d forward lines:\n%s", n, got)
	}
	if !strings.HasPrefix(got, "#!/bin/bash\n# Header.\n\n# pshield:") || !strings.HasSuffix(got, "\n\nset -euo pipefail\necho body\n") {
		t.Errorf("placement:\n%s", got)
	}
}

// A hand-placed line may sit below code: approval leaves the file alone.
func TestWorkspaceActions_AllowAcceptsCodeAboveTheLine(t *testing.T) {
	body := "#!/bin/sh\nDIR=$(pwd)\n" + workspace.ForwardLine("a") + "\n"
	configDir, root, _ := actionFixture(t, body)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	if got := string(mustRead(t, filepath.Join(root, "s.sh"))); got != body {
		t.Errorf("the script was changed:\n%s", got)
	}
}

func TestWorkspaceActions_AllowRefusesTheWrongAction(t *testing.T) {
	body := "#!/bin/sh\n" + workspace.ForwardLine("other") + "\n"
	configDir, root, _ := actionFixture(t, body)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code == 0 {
		t.Error("allow accepted a line for another action")
	}
	if got := string(mustRead(t, filepath.Join(root, "s.sh"))); got != body {
		t.Errorf("the script was changed:\n%s", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(configDir, "actions")); len(entries) != 0 {
		t.Errorf("a refused approval stored files: %v", entries)
	}
}

// twoActionFixture adds a second action with its own script to the fixture.
func twoActionFixture(t *testing.T) (configDir, root string, cfg *workspace.Config) {
	t.Helper()
	configDir, root, _ = actionFixture(t, "#!/bin/sh\necho a1\n")
	if err := os.WriteFile(filepath.Join(root, "t.sh"), []byte("#!/bin/sh\necho b1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := "actions:\n  a:\n    run: [\"{locked:s.sh}\"]\n  b:\n    run: [\"{locked:t.sh}\"]\nappend:\n  actions: [a, b]\n"
	if err := os.WriteFile(filepath.Join(root, ".pshield/config.yaml"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := workspace.LoadConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	return configDir, root, cfg
}

func editScript(t *testing.T, root, file, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, file), []byte("#!/bin/sh\n"+workspace.ForwardLine(name)+"\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// allow NAME approves that action and leaves the others on what they had.
func TestWorkspaceActions_AllowOneName(t *testing.T) {
	configDir, root, cfg := twoActionFixture(t)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	stored := func(name, file string) string {
		t.Helper()
		d, err := policy.LoadDefaults(configDir)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := cfg.CheckAction(configDir, root, name, d.ActionsApproved[root])
		if err != nil {
			t.Fatal(err)
		}
		return string(mustRead(t, filepath.Join(tree, file)))
	}
	editScript(t, root, "s.sh", "a", "echo a2")
	editScript(t, root, "t.sh", "b", "echo b2")

	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", "a", root}); code != 0 {
		t.Fatalf("allow a: code = %d", code)
	}
	if got := stored("a", "s.sh"); !strings.Contains(got, "a2") {
		t.Errorf("a was not approved:\n%s", got)
	}
	if got := stored("b", "t.sh"); !strings.Contains(got, "b1") || strings.Contains(got, "b2") {
		t.Errorf("b changed without being named:\n%s", got)
	}
	d, err := policy.LoadDefaults(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.ActionEdits(root, "b", d.ActionsApproved[root]); len(got) != 1 {
		t.Errorf("b's edits = %v", got)
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", "nope", root}); code == 0 {
		t.Error("allow accepted an action that does not exist")
	}
}

// allow NAME adds the line only to the action it was given.
func TestWorkspaceActions_AllowOneNameEditsOnlyThatScript(t *testing.T) {
	configDir, root, _ := twoActionFixture(t)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", "a", root}); code != 0 {
		t.Fatalf("allow a: code = %d", code)
	}
	if got := string(mustRead(t, filepath.Join(root, "t.sh"))); strings.Contains(got, "PSHIELD") {
		t.Errorf("b's script was changed:\n%s", got)
	}
}

func storedCopies(t *testing.T, configDir, name string) int {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(configDir, "actions", "*", name, "*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(found)
}

func TestWorkspaceActions_KeepsEarlierCopies(t *testing.T) {
	for _, tc := range []struct {
		setting string
		want    int // the current copy and the earlier ones
	}{
		{"", 4},
		{"action_copies_kept: 1\n", 2},
		{"action_copies_kept: 0\n", 1},
	} {
		configDir, root, _ := actionFixture(t, "#!/bin/sh\necho v0\n")
		if tc.setting != "" {
			p := filepath.Join(configDir, "config.yaml")
			if err := os.WriteFile(p, append(mustRead(t, p), []byte(tc.setting)...), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		for i := 1; i <= 6; i++ {
			editScript(t, root, "s.sh", "a", "echo v"+strconv.Itoa(i))
			if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
				t.Fatalf("allow: code = %d", code)
			}
			time.Sleep(15 * time.Millisecond) // the file clock is coarse
		}
		if got := storedCopies(t, configDir, "a"); got != tc.want {
			t.Errorf("%q: %d copies, want %d", tc.setting, got, tc.want)
		}
	}
}

// A full allow forgets actions that are gone; allow NAME does not.
func TestWorkspaceActions_RemovedActionsCopies(t *testing.T) {
	configDir, root, _ := twoActionFixture(t)
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	conf := "actions:\n  a:\n    run: [\"{locked:s.sh}\"]\nappend:\n  actions: [a]\n"
	if err := os.WriteFile(filepath.Join(root, ".pshield/config.yaml"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", "a", root}); code != 0 {
		t.Fatalf("allow a: code = %d", code)
	}
	if storedCopies(t, configDir, "b") == 0 {
		t.Error("allow NAME removed another action's copies")
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("full allow: code = %d", code)
	}
	if got := storedCopies(t, configDir, "b"); got != 0 {
		t.Errorf("%d copies of a removed action survived", got)
	}
}

func TestDescribeChange(t *testing.T) {
	var b strings.Builder
	describeChange(&b, []byte("a\nb\nc\n"), []byte("a\nX\nY\nc\n"))
	want := "    changes since the last approval, from line 2:\n    - b\n    + X\n    + Y\n"
	if b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
	b.Reset()
	describeChange(&b, []byte("same"), []byte("same"))
	if !strings.Contains(b.String(), "unchanged") {
		t.Errorf("got %q", b.String())
	}
}

// workspace actions allow records approvals that the launch check accepts,
// list reports them, and workspace remove takes them away with their copies.
func TestWorkspaceActions_AllowListRemove(t *testing.T) {
	configDir, root, cfg := actionFixture(t, "#!/bin/sh\necho hi\n")
	approved := func() bool {
		d, err := policy.LoadDefaults(configDir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = cfg.CheckAction(configDir, root, "a", d.ActionsApproved[root])
		return err == nil
	}
	if approved() {
		t.Fatal("approved before allow")
	}
	if code := runWorkspaceActions(configDir, []string{"list", root}); code != 0 {
		t.Errorf("list: code = %d", code)
	}
	if code := runWorkspaceActions(configDir, []string{"allow", root}); code == 0 {
		t.Error("allow without a terminal or --yes succeeded")
	}
	if approved() {
		t.Fatal("approved without confirmation")
	}
	if got := string(mustRead(t, filepath.Join(root, "s.sh"))); strings.Contains(got, "pshield") {
		t.Errorf("the script was changed without confirmation:\n%s", got)
	}
	if code := runWorkspaceActions(configDir, []string{"allow", "--yes", root}); code != 0 {
		t.Fatalf("allow: code = %d", code)
	}
	if !approved() {
		t.Fatal("not approved after allow")
	}
	if code := runWorkspaceRemove(configDir, []string{root}); code != 0 {
		t.Fatalf("remove: code = %d", code)
	}
	if d, _ := policy.LoadDefaults(configDir); len(d.ActionsApproved) != 0 {
		t.Errorf("approvals survived workspace remove: %v", d.ActionsApproved)
	}
	if entries, _ := os.ReadDir(filepath.Join(configDir, "actions")); len(entries) != 0 {
		t.Errorf("copies survived workspace remove: %v", entries)
	}
}
