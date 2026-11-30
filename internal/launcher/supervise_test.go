// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/sandbox"
)

// The supervise tests run this test binary as a fake bwrap with the real
// process layout: the outer bwrap (no signal handling, so a group SIGINT
// kills it; exits with the tool's status as soon as the tool exits), the
// sandbox's init (holds the --sync-fd, ignores SIGINT like a PID namespace's
// init, reaps every process until none is left), and the tool.
const fakeRoleEnv = "PSHIELD_FAKE_BWRAP_ROLE"

func TestMain(m *testing.M) {
	switch os.Getenv(fakeRoleEnv) {
	case "":
		os.Exit(m.Run())
	case "bwrap":
		fakeBwrap()
	case "init":
		fakeInit()
	case "tool":
		fakeTool()
	case "daemon":
		fakeDaemon()
	}
}

func reexec(role string, extra []*os.File, args ...string) *exec.Cmd {
	exe, _ := os.Executable()
	c := exec.Command(exe, args...)
	c.Env = append(os.Environ(), fakeRoleEnv+"="+role)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	c.ExtraFiles = extra
	return c
}

// fakeBwrap: bwrap --sync-fd N --info-fd M <tool mode> <dir>
func fakeBwrap() {
	a := os.Args[1:]
	syncFD, _ := strconv.Atoi(a[1])
	infoFD, _ := strconv.Atoi(a[3])
	// Like bwrap's event fd: the init reports the tool's exit status on it.
	statusR, statusW, err := os.Pipe()
	if err != nil {
		os.Exit(1)
	}
	initCmd := reexec("init", []*os.File{os.NewFile(uintptr(syncFD), "sync"), statusW}, a[4:]...)
	if err := initCmd.Start(); err != nil {
		os.Exit(1)
	}
	statusW.Close()
	info := os.NewFile(uintptr(infoFD), "info")
	fmt.Fprintf(info, "{\n    \"child-pid\": %d,\n    \"cgroup-namespace\": 4026531835\n}\n", initCmd.Process.Pid)
	info.Close()
	var code int
	if _, err := fmt.Fscan(statusR, &code); err == nil {
		os.Exit(code)
	}
	os.Exit(waitCode(initCmd.Wait()))
}

// fakeInit ignores SIGINT like the init of a PID namespace, unless
// PSHIELD_FAKE_SHARED is set: with share: [pid] it is an ordinary process in
// the terminal's group and dies of a Ctrl-C, orphaning the tool.
func fakeInit() {
	shared := os.Getenv("PSHIELD_FAKE_SHARED") != ""
	if !shared {
		signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	}
	// Orphans come to the init, as in a PID namespace.
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0) //nolint:errcheck

	syscall.CloseOnExec(3) // like bwrap: the tool does not get the sync fd
	syscall.CloseOnExec(4) // or the status pipe
	status := os.NewFile(4, "status")
	tool := reexec("tool", nil, os.Args[1:]...)
	signal.Reset() // the tool starts with default dispositions
	if err := tool.Start(); err != nil {
		os.Exit(1)
	}
	if !shared {
		signal.Ignore(syscall.SIGINT, syscall.SIGQUIT)
	}
	code := 0
	for {
		var ws syscall.WaitStatus
		p, err := syscall.Wait4(-1, &ws, 0, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			os.Exit(code)
		}
		if p == tool.Process.Pid {
			code = ws.ExitStatus()
			if ws.Signaled() {
				code = 128 + int(ws.Signal())
			}
			fmt.Fprintln(status, code) //nolint:errcheck // bwrap may be gone already
			status.Close()
		}
	}
}

// fakeTool modes: "cleanup" (on SIGINT/SIGTERM: work 300 ms, write done, exit
// 0), "ignore" (ignores both, runs for an hour), and "daemon"/"daemon-ignore"
// (starts a fakeDaemon, which outlives it, then exits 3 at once). All write
// their PID to <dir>/pid once ready.
func fakeTool() {
	mode, dir := os.Args[1], os.Args[2]
	if strings.HasPrefix(mode, "daemon") {
		os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600) //nolint:errcheck
		d := reexec("daemon", nil, mode, dir)
		d.Stdout, d.Stderr = nil, nil // a daemon detaches from the terminal
		if d.Start() != nil {
			os.Exit(1)
		}
		for !exists(filepath.Join(dir, "daemon")) {
			time.Sleep(5 * time.Millisecond)
		}
		os.Exit(3)
	}
	sigs := make(chan os.Signal, 4)
	if mode == "ignore" {
		signal.Ignore(syscall.SIGINT, syscall.SIGTERM)
	} else {
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	}
	os.WriteFile(filepath.Join(dir, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600) //nolint:errcheck
	if mode == "ignore" {
		time.Sleep(time.Hour)
	}
	<-sigs
	time.Sleep(300 * time.Millisecond)
	os.WriteFile(filepath.Join(dir, "done"), nil, 0o600) //nolint:errcheck
	os.Exit(0)
}

// fakeDaemon is what a tool leaves behind, like wl-copy serving the
// clipboard: it runs until SIGTERM (then writes daemon-done), or for an hour
// in "daemon-ignore" mode. It writes its PID to <dir>/daemon once ready.
func fakeDaemon() {
	mode, dir := os.Args[1], os.Args[2]
	sigs := make(chan os.Signal, 1)
	if mode == "daemon-ignore" {
		signal.Ignore(syscall.SIGTERM)
	} else {
		signal.Notify(sigs, syscall.SIGTERM)
	}
	os.WriteFile(filepath.Join(dir, "daemon"), []byte(strconv.Itoa(os.Getpid())), 0o600) //nolint:errcheck
	if mode == "daemon-ignore" {
		time.Sleep(time.Hour)
	}
	<-sigs
	os.WriteFile(filepath.Join(dir, "daemon-done"), nil, 0o600) //nolint:errcheck
	os.Exit(0)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func waitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws := ee.Sys().(syscall.WaitStatus); ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	if err != nil {
		return 1
	}
	return 0
}

// startSupervised runs supervise on a fake bwrap in its own process group and
// returns the tool's PID once it is ready, plus a channel for the result.
func startSupervised(t *testing.T, mode string, timeout time.Duration, shared bool) (dir string, pgid, toolPID int, result chan [2]int) {
	t.Helper()
	dir = t.TempDir()
	cmd := reexec("bwrap", nil, mode, dir)
	if shared {
		cmd.Env = append(cmd.Env, "PSHIELD_FAKE_SHARED=1")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	result = make(chan [2]int, 1)
	go func() {
		code, err := supervise(cmd, timeout, "fake", nil, func(r runPIDs) {
			// Every report, one line each: "bwrap init adopted..."
			f, _ := os.OpenFile(filepath.Join(dir, "reports"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			fmt.Fprintln(f, r.Bwrap, r.Init, r.Adopted)
			f.Close()
		})
		if err != nil {
			code = -1
		}
		result <- [2]int{code}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(dir, "pid")); err == nil && len(data) > 0 {
			toolPID, _ = strconv.Atoi(string(data))
			pgid, _ = syscall.Getpgid(toolPID)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("fake tool never started")
	return
}

func awaitResult(t *testing.T, result chan [2]int, within time.Duration) int {
	t.Helper()
	select {
	case r := <-result:
		return r[0]
	case <-time.After(within):
		t.Fatalf("supervise did not return within %s", within)
		return 0
	}
}

// Ctrl-C at a terminal: the whole foreground group gets SIGINT, bwrap dies at
// once, and the run must last until the tool has finished its cleanup.
func TestSupervise_CtrlCWaitsForCleanup(t *testing.T) {
	dir, pgid, _, result := startSupervised(t, "cleanup", time.Minute, false)
	syscall.Kill(-pgid, syscall.SIGINT)       //nolint:errcheck // the terminal's group signal
	syscall.Kill(os.Getpid(), syscall.SIGINT) //nolint:errcheck // and pshield's copy
	code := awaitResult(t, result, 10*time.Second)
	if _, err := os.Stat(filepath.Join(dir, "done")); err != nil {
		t.Errorf("supervise returned before the tool finished its cleanup")
	}
	if code != 130 {
		t.Errorf("exit code = %d, want 130 (bwrap killed by SIGINT)", code)
	}
}

// share: [pid]: the Ctrl-C also kills the sandbox's init, which closes the
// sync fd at once; the orphaned tool is adopted by pshield (a subreaper), and
// the run lasts until its cleanup is done.
func TestSupervise_SharedPIDWaitsForAdoptedTool(t *testing.T) {
	dir, pgid, toolPID, result := startSupervised(t, "cleanup", time.Minute, true)
	syscall.Kill(-pgid, syscall.SIGINT)       //nolint:errcheck
	syscall.Kill(os.Getpid(), syscall.SIGINT) //nolint:errcheck
	code := awaitResult(t, result, 10*time.Second)
	if _, err := os.Stat(filepath.Join(dir, "done")); err != nil {
		t.Errorf("supervise returned before the adopted tool finished its cleanup")
	}
	// The adopted tool was reported (for the lease) while it cleaned up, and
	// the set emptied again once it had exited and been reaped.
	adoptedTool, last := false, ""
	for _, r := range reports(t, dir) {
		adoptedTool = adoptedTool || r[2] == fmt.Sprintf("[%d]", toolPID)
		last = r[2]
	}
	if !adoptedTool || last != "[]" {
		t.Errorf("adopted reports = %v, want [%d] and then []", reports(t, dir), toolPID)
	}
	if code != 130 {
		t.Errorf("exit code = %d, want 130", code)
	}
}

// reports reads every report startSupervised recorded: bwrap, init, adopted.
func reports(t *testing.T, dir string) (lines [][3]string) {
	t.Helper()
	data, _ := os.ReadFile(filepath.Join(dir, "reports"))
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		f := strings.SplitN(l, " ", 3)
		if len(f) == 3 {
			lines = append(lines, [3]string{f[0], f[1], f[2]})
		}
	}
	return lines
}

// report gets bwrap's PID first (right after it starts, before --info-fd),
// then the init's from --info-fd: the launcher records both in the lease.
func TestSupervise_ReportsBwrapThenInit(t *testing.T) {
	dir, _, toolPID, result := startSupervised(t, "cleanup", time.Minute, false)
	r := reports(t, dir)
	if len(r) < 2 || r[0][1] != "0" {
		t.Fatalf("reports = %v, want bwrap alone first, then the init", r)
	}
	bwrap, _ := strconv.Atoi(r[0][0])
	init, _ := strconv.Atoi(r[1][1])
	if bwrap <= 0 || r[1][0] != r[0][0] || init <= 0 {
		t.Fatalf("reports = %v", r)
	}
	if !reflect.DeepEqual(sandbox.ReadChildren(bwrap), []int{init}) {
		t.Errorf("bwrap %d's children = %v, want the init %d", bwrap, sandbox.ReadChildren(bwrap), init)
	}
	if !reflect.DeepEqual(sandbox.ReadChildren(init), []int{toolPID}) {
		t.Errorf("init %d's children = %v, want the tool %d", init, sandbox.ReadChildren(init), toolPID)
	}
	syscall.Kill(os.Getpid(), syscall.SIGTERM) //nolint:errcheck
	awaitResult(t, result, 10*time.Second)
}

// SIGTERM sent to pshield alone is forwarded to the tool, and bwrap, still
// alive, reports the tool's own exit code.
func TestSupervise_ForwardsSIGTERM(t *testing.T) {
	dir, _, _, result := startSupervised(t, "cleanup", time.Minute, false)
	syscall.Kill(os.Getpid(), syscall.SIGTERM) //nolint:errcheck
	code := awaitResult(t, result, 10*time.Second)
	if _, err := os.Stat(filepath.Join(dir, "done")); err != nil {
		t.Errorf("the tool never got the forwarded SIGTERM")
	}
	if code != 0 {
		t.Errorf("exit code = %d, want the tool's 0", code)
	}
}

// A tool that ignores the stop signal is killed, with everything in the
// sandbox, when the deadline runs out.
func TestSupervise_DeadlineKillsSandbox(t *testing.T) {
	_, _, toolPID, result := startSupervised(t, "ignore", 300*time.Millisecond, false)
	start := time.Now()
	syscall.Kill(os.Getpid(), syscall.SIGTERM) //nolint:errcheck
	code := awaitResult(t, result, 10*time.Second)
	if code != 137 {
		t.Errorf("exit code = %d, want 137", code)
	}
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("killed after %s, before the 300ms deadline", took)
	}
	// The tool is gone (reaped by its init, which the kill also took down).
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(toolPID, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(toolPID, 0); err == nil {
		t.Errorf("tool %d still running after the deadline kill", toolPID)
	}
}

// The tool exits by itself and leaves a daemon in the sandbox (such as a
// daemonized wl-copy). The run ends with the tool: the daemon gets SIGTERM,
// and the exit code is the tool's.
func TestSupervise_ToolExitStopsLeftovers(t *testing.T) {
	dir, _, _, result := startSupervised(t, "daemon", time.Minute, false)
	code := awaitResult(t, result, 10*time.Second)
	if !exists(filepath.Join(dir, "daemon-done")) {
		t.Errorf("the daemon left by the tool never got SIGTERM")
	}
	if code != 3 {
		t.Errorf("exit code = %d, want the tool's 3", code)
	}
}

// A leftover that ignores SIGTERM is killed at the deadline, and the exit
// code is still the tool's.
func TestSupervise_ToolExitDeadlineKillsLeftovers(t *testing.T) {
	dir, _, _, result := startSupervised(t, "daemon-ignore", 300*time.Millisecond, false)
	code := awaitResult(t, result, 10*time.Second)
	if code != 3 {
		t.Errorf("exit code = %d, want the tool's 3", code)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "daemon"))
	daemon, _ := strconv.Atoi(string(data))
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(daemon, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if daemon <= 0 || syscall.Kill(daemon, 0) == nil {
		t.Errorf("daemon %d still running after the deadline kill", daemon)
	}
}

func TestReportsToolExit(t *testing.T) {
	run := func(args ...string) error { return exec.Command("sh", append([]string{"-c"}, args...)...).Run() }
	if !reportsToolExit(nil) || !reportsToolExit(run("exit 3")) {
		t.Errorf("an exit status is the tool's")
	}
	if reportsToolExit(run("kill -INT $$")) {
		t.Errorf("bwrap dying of a signal is not the tool's exit")
	}
	if reportsToolExit(errors.New("other")) {
		t.Errorf("a non-exit error is not the tool's exit")
	}
}

func TestForwardSignal(t *testing.T) {
	for _, c := range []struct {
		sig        os.Signal
		foreground bool
		want       bool
	}{
		{syscall.SIGINT, true, false}, // the terminal already sent it to the tool
		{syscall.SIGQUIT, true, false},
		{syscall.SIGINT, false, true}, // kill -INT from a script
		{syscall.SIGQUIT, false, true},
		{syscall.SIGTERM, true, true},
		{syscall.SIGTERM, false, true},
		{syscall.SIGHUP, true, true},
	} {
		if got := forwardSignal(c.sig, c.foreground); got != c.want {
			t.Errorf("forwardSignal(%v, foreground=%v) = %v, want %v", c.sig, c.foreground, got, c.want)
		}
	}
}

func TestReadChildPID(t *testing.T) {
	// bwrap's --info-fd output.
	if got := readChildPID(strings.NewReader("{\n    \"child-pid\": 4242,\n    \"cgroup-namespace\": 4026531835,\n    \"pid-namespace\": 4026532300\n}\n")); got != 4242 {
		t.Errorf("child-pid = %d, want 4242", got)
	}
	if got := readChildPID(strings.NewReader("")); got != 0 {
		t.Errorf("empty info = %d, want 0", got)
	}
}

func TestExitCode(t *testing.T) {
	if got := exitCode(nil, false); got != 0 {
		t.Errorf("clean exit = %d", got)
	}
	if got := exitCode(errors.New("other"), false); got != 1 {
		t.Errorf("non-exit error = %d", got)
	}
	if got := exitCode(nil, true); got != 137 {
		t.Errorf("deadline kill = %d", got)
	}
}
