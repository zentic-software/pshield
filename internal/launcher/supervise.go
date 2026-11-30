// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"github.com/zentic-software/pshield/internal/sandbox"
)

// stopSignals are the signals that ask pshield to stop the sandbox. pshield
// itself never dies of them: it stays until the sandbox is gone, so the
// token, network policy, forwards and D-Bus proxy outlive the tool's cleanup.
var stopSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// supervise runs bwrap (cmd, not yet started) and returns the run's exit code
// once the whole sandbox is gone, not merely once bwrap has exited.
//
// A terminal Ctrl-C reaches the whole foreground process group. The outer
// bwrap handles no signals and dies at once, while the sandbox keeps running:
// its init (in a PID namespace) ignores signals from outside, and the tool
// handles the interrupt, often by cleaning up over the network. Returning when
// bwrap exits would remove the token and forwards under that cleanup (its
// next proxy request: 403 invalid_token). So bwrap runs with --sync-fd, which
// its init holds until every process in the sandbox has exited; that EOF
// ends the run. --info-fd gives the init's host PID, for forwarding and the
// deadline.
//
// report gets the sandbox's processes as they become known, for the lease
// (the service kills them if pshield dies without cleaning up): bwrap right
// after it starts, the init once bwrap reports it, and the adopted set
// whenever it changes.
//
// With share: [pid] the init is an ordinary process in the terminal's
// foreground group, so a Ctrl-C kills it too and the sync fd closes while the
// tool may still run. pshield is therefore a child subreaper: the orphaned
// tool is reparented to it, and the run also lasts until no adopted process
// is left. own lists pshield's other children (xdg-dbus-proxy), which are not
// part of the sandbox. Adopted processes are checked every adoptPoll: with
// share: [pid] a tool's orphans are reparented to pshield while the run goes
// on, not only after a Ctrl-C.
//
// On a stop signal, pshield forwards it to the sandbox's processes unless the
// terminal already delivered it (see forwardSignal), and starts the stop
// deadline: if the sandbox is still running stopTimeout later, every process
// in it is killed.
//
// When the tool itself exits (bwrap reports its status), anything it left in
// the sandbox, such as a daemonized wl-copy serving the clipboard, would keep
// the run going forever. Those processes get SIGTERM and the same deadline,
// and the run's exit code stays the tool's.
func supervise(cmd *exec.Cmd, stopTimeout time.Duration, tool string, own []int, report func(runPIDs)) (int, error) {
	syncR, syncW, err := os.Pipe()
	if err != nil {
		return 1, err
	}
	defer syncR.Close()
	infoR, infoW, err := os.Pipe()
	if err != nil {
		syncW.Close()
		return 1, err
	}
	defer infoR.Close()

	// ExtraFiles[i] is fd 3+i in bwrap; the options go before everything else.
	syncFD := 3 + len(cmd.ExtraFiles)
	cmd.ExtraFiles = append(cmd.ExtraFiles, syncW, infoW)
	cmd.Args = append([]string{cmd.Args[0], "--sync-fd", strconv.Itoa(syncFD), "--info-fd", strconv.Itoa(syncFD + 1)}, cmd.Args[1:]...)

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)

	// Best effort: without it a share: [pid] tool orphaned by a Ctrl-C goes
	// to the system's reaper and the run ends with the init.
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0) //nolint:errcheck

	err = cmd.Start()
	// bwrap holds its own copies; ours would keep the readers from seeing EOF.
	syncW.Close()
	infoW.Close()
	if err != nil {
		return 1, err
	}
	notOurs := map[int]bool{cmd.Process.Pid: true}
	for _, p := range own {
		notOurs[p] = true
	}
	adopted := func() []int {
		var out []int
		for _, p := range sandbox.ReadChildren(os.Getpid()) {
			if !notOurs[p] {
				out = append(out, p)
			}
		}
		return out
	}
	// reapAdopted collects adopted processes that have exited (bwrap and own
	// are waited for elsewhere) and returns those still there.
	reapAdopted := func() []int {
		for _, p := range adopted() {
			var ws syscall.WaitStatus
			syscall.Wait4(p, &ws, syscall.WNOHANG, nil) //nolint:errcheck // reaps it if it has exited
		}
		return adopted()
	}
	pids := runPIDs{Bwrap: cmd.Process.Pid}
	if report != nil {
		report(pids)
	}
	tick := time.NewTicker(adoptPoll)
	defer tick.Stop()

	initPID := make(chan int, 1)
	go func() { initPID <- readChildPID(infoR) }()
	sandboxGone := make(chan struct{})
	go func() {
		io.Copy(io.Discard, syncR) //nolint:errcheck // EOF or error: either way the init is gone
		close(sandboxGone)
	}()
	bwrapDone := make(chan error, 1)
	go func() { bwrapDone <- cmd.Wait() }()

	var (
		pid         int
		pidKnown    bool
		deadline    <-chan time.Time
		stopSig     os.Signal
		killed      bool
		gone        bool
		exited      bool
		toolExited  bool
		leftStopped bool
		waitErr     error
		initPIDChan = initPID
	)
	// The run is over when bwrap has exited, the sandbox's init is gone, and
	// no adopted process is left.
	for !gone || !exited || len(reapAdopted()) > 0 {
		select {
		case p := <-initPIDChan:
			pid, pidKnown, initPIDChan = p, true, nil
			if report != nil && p > 0 {
				pids.Init = p
				report(pids)
			}
		case <-sandboxGone:
			gone, sandboxGone = true, nil
		case waitErr = <-bwrapDone:
			exited = true
			toolExited = reportsToolExit(waitErr)
		case <-tick.C:
			if left := reapAdopted(); !sameInts(left, pids.Adopted) {
				pids.Adopted = left
				if report != nil {
					report(pids)
				}
			}
		case sig := <-sigs:
			if stopSig == nil {
				stopSig = sig
				deadline = time.After(stopTimeout)
			}
			if forwardSignal(sig, inForeground()) {
				for _, p := range targets(pid, pidKnown, adopted()) {
					syscall.Kill(p, sig.(syscall.Signal)) //nolint:errcheck // it may have exited meanwhile
				}
			}
		case <-deadline:
			deadline = nil
			if stopSig != nil {
				fmt.Fprintf(os.Stderr, "pshield: %s is still running %s after %s; killing the sandbox\n", tool, stopTimeout, signalName(stopSig))
			} else {
				fmt.Fprintf(os.Stderr, "pshield: processes left by %s are still running %s after it exited; killing the sandbox\n", tool, stopTimeout)
			}
			killed = true
			for _, p := range targets(pid, pidKnown, adopted()) {
				syscall.Kill(p, syscall.SIGKILL) //nolint:errcheck
			}
			if pidKnown {
				syscall.Kill(pid, syscall.SIGKILL) //nolint:errcheck
			}
			if cmd.Process != nil {
				cmd.Process.Kill() //nolint:errcheck
			}
		}
		// Once the tool has exited and the init is known (its descendants are
		// what the tool left), stop the leftovers.
		if toolExited && !leftStopped && initPIDChan == nil {
			leftStopped = true
			for _, p := range targets(pid, pidKnown, adopted()) {
				syscall.Kill(p, syscall.SIGTERM) //nolint:errcheck // it may have exited meanwhile
			}
			if deadline == nil && !killed {
				deadline = time.After(stopTimeout)
			}
		}
	}
	return exitCode(waitErr, killed && !toolExited), nil
}

// reportsToolExit reports whether bwrap's wait result is the tool's exit
// status. bwrap exits with it as soon as the tool exits (a tool killed by
// signal N is reported as 128+N), while bwrap itself dying of a signal (a
// terminal Ctrl-C, the deadline kill) says nothing about the tool.
func reportsToolExit(waitErr error) bool {
	if waitErr == nil {
		return true
	}
	ee, ok := waitErr.(*exec.ExitError)
	if !ok {
		return false
	}
	ws, ok := ee.Sys().(syscall.WaitStatus)
	return ok && ws.Exited()
}

// prSetChildSubreaper is PR_SET_CHILD_SUBREAPER (linux/prctl.h).
const prSetChildSubreaper = 36

// adoptPoll is how often supervise looks for adopted processes, and so the
// longest an adopted process goes unrecorded in the lease.
const adoptPoll = 50 * time.Millisecond

// runPIDs are a run's processes as supervise knows them (see report).
type runPIDs struct {
	Bwrap, Init int
	Adopted     []int
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// targets lists the sandbox's processes to signal: every descendant of the
// init (the tool and anything it started) and every adopted orphan with its
// descendants. The init itself is spared a forwarded signal: it has no
// handler, so in a shared PID namespace a SIGTERM would kill it and leave the
// tool behind. Once bwrap has exited the init is itself adopted; it is still
// spared, and its descendants are listed once.
func targets(initPID int, known bool, adopted []int) []int {
	var out []int
	if known {
		out = append(out, sandbox.Descendants(initPID, sandbox.ReadChildren)...)
	}
	for _, p := range adopted {
		if known && p == initPID {
			continue
		}
		out = append(out, p)
		out = append(out, sandbox.Descendants(p, sandbox.ReadChildren)...)
	}
	return out
}

// signalName returns the conventional name of a stop signal ("SIGINT").
func signalName(sig os.Signal) string {
	switch sig {
	case syscall.SIGINT:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	case syscall.SIGHUP:
		return "SIGHUP"
	case syscall.SIGQUIT:
		return "SIGQUIT"
	}
	return sig.String()
}

// forwardSignal reports whether pshield should pass sig on to the sandbox.
// SIGINT and SIGQUIT from a terminal (Ctrl-C, Ctrl-\) already reach the tool,
// which shares pshield's foreground process group; a second copy would make
// many tools force-quit ("press Ctrl-C again to exit now"). Sent any other
// way, and for SIGTERM and SIGHUP, which are usually aimed at pshield alone,
// it is passed on.
func forwardSignal(sig os.Signal, foreground bool) bool {
	if foreground && (sig == syscall.SIGINT || sig == syscall.SIGQUIT) {
		return false
	}
	return true
}

// inForeground reports whether pshield is in the foreground process group of
// its controlling terminal, the group a terminal's Ctrl-C is sent to.
func inForeground() bool {
	for _, fd := range []uintptr{0, 1, 2} {
		var pgrp int32
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&pgrp)))
		if errno == 0 {
			return int(pgrp) == syscall.Getpgrp()
		}
	}
	return false
}

// readChildPID reads bwrap's --info-fd JSON ({"child-pid": N, ...}): the host
// PID of the sandbox's init. 0 if bwrap failed before writing it.
func readChildPID(r io.Reader) int {
	var info struct {
		ChildPID int `json:"child-pid"`
	}
	if err := json.NewDecoder(r).Decode(&info); err != nil {
		return 0
	}
	return info.ChildPID
}

// exitCode maps bwrap's wait result to pshield's exit code: the tool's own
// code when bwrap reported it, 128+N when bwrap died of signal N (a terminal
// Ctrl-C: 130), and 137 when pshield killed the sandbox at the deadline.
func exitCode(waitErr error, killed bool) int {
	if killed {
		return 128 + int(syscall.SIGKILL)
	}
	if waitErr == nil {
		return 0
	}
	ee, ok := waitErr.(*exec.ExitError)
	if !ok {
		return 1
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ee.ExitCode()
}
