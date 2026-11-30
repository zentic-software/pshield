// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zentic-software/pshield/internal/debuglog"
	"github.com/zentic-software/pshield/internal/policy"
	"github.com/zentic-software/pshield/internal/sandbox"
	"github.com/zentic-software/pshield/internal/workspace"
)

const (
	// actionDirInSandbox is where a run's action socket directory is mounted.
	actionDirInSandbox = "/run/pshield/actions"
	actionSocketName   = "action.sock"

	// maxActionRequest bounds one request, which comes from the sandbox.
	maxActionRequest = 8 << 20
	// maxActionConns bounds the requests served at once, so a sandbox cannot
	// use the launcher to start processes without limit.
	maxActionConns = 64
	// actionRequestTimeout is how long a connection may take to send its
	// request; it holds a slot of maxActionConns meanwhile.
	actionRequestTimeout = 10 * time.Second
	// actionStopGrace is the time between SIGTERM and SIGKILL when an action
	// is stopped.
	actionStopGrace = 5 * time.Second

	// actionFailed is pshield actions' exit code when the action did not run.
	actionFailed = 125
)

// actionRequest is what the client sends. Env is the caller's environment;
// the broker uses it only for an action with pass_caller_env.
type actionRequest struct {
	Op     string   `json:"op"` // "list" or "run"
	Action string   `json:"action,omitempty"`
	Args   []string `json:"args,omitempty"`
	Env    []string `json:"env,omitempty"`
}

// actionReply is the broker's one reply to a request.
type actionReply struct {
	Actions []string `json:"actions,omitempty"`
	Exit    *int     `json:"exit,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Protocol: the client connects, sends one byte with its stdin, stdout, and
// stderr as SCM_RIGHTS (no descriptors for "list"), then the request as one
// line of JSON, and waits for one line of JSON back. The action uses the
// caller's descriptors directly, so pshield copies no output and pipes behave
// as they would for a local command. Closing the connection stops the action.

// actionBroker serves a run's action socket. It lives in the launcher, which
// is outside the sandbox and owns the run's lifetime, so an action ends with
// its run. pshield-service cannot do this: its AppArmor profile allows no
// exec and no access to the user's files.
type actionBroker struct {
	ln      *net.UnixListener
	root    string // workspace root
	tool    string
	runID   string // sandbox.LogRunID, never the token
	actions map[string]*workspace.Action
	// approved returns the directory of an action's approved copy and the
	// locked files edited since. It runs on every call, so a new approval
	// applies without restarting the tool.
	approved func(name string) (tree string, edits []string, err error)
	log      *debuglog.Client // nil without log.sock
	grace    time.Duration

	slots   chan struct{}
	stop    chan struct{}
	closing sync.Once
	wg      sync.WaitGroup
}

// startActionBroker listens on sock, in a directory only this run can reach,
// and serves until Close.
func startActionBroker(sock string, b *actionBroker) (*actionBroker, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	b.ln, b.slots, b.stop = ln, make(chan struct{}, maxActionConns), make(chan struct{})
	if b.grace == 0 {
		b.grace = actionStopGrace
	}
	b.wg.Add(1)
	go b.accept()
	return b, nil
}

// Close stops listening, stops every running action, and waits for them.
func (b *actionBroker) Close() {
	b.closing.Do(func() {
		close(b.stop)
		b.ln.Close() //nolint:errcheck
	})
	b.wg.Wait()
}

func (b *actionBroker) accept() {
	defer b.wg.Done()
	for {
		conn, err := b.ln.AcceptUnix()
		if err != nil {
			select {
			case <-b.stop:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // EMFILE and the like
			continue
		}
		select {
		case b.slots <- struct{}{}:
		default:
			writeActionReply(conn, actionReply{Error: fmt.Sprintf("too many action requests at once (limit %d)", maxActionConns)})
			conn.Close() //nolint:errcheck
			continue
		}
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			defer func() { <-b.slots }()
			defer conn.Close() //nolint:errcheck
			b.serve(conn)
		}()
	}
}

func writeActionReply(conn *net.UnixConn, r actionReply) {
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	conn.Write(append(data, '\n')) //nolint:errcheck // the caller may be gone
}

// readActionRequest reads the descriptor byte and the request line. The
// returned files are the caller's, whatever the request turns out to be.
func readActionRequest(conn *net.UnixConn) (actionRequest, []*os.File, error) {
	var req actionRequest
	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(16*4))
	_, oobn, flags, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return req, nil, err
	}
	var files []*os.File
	if oobn > 0 {
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return req, nil, err
		}
		for i := range msgs {
			fds, err := syscall.ParseUnixRights(&msgs[i])
			if err != nil {
				continue
			}
			for _, fd := range fds {
				files = append(files, os.NewFile(uintptr(fd), "action-stdio"))
			}
		}
	}
	if flags&syscall.MSG_CTRUNC != 0 {
		return req, files, errors.New("too many descriptors")
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxActionRequest)).ReadBytes('\n')
	if err != nil {
		return req, files, fmt.Errorf("read request: %w", err)
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return req, files, fmt.Errorf("parse request: %w", err)
	}
	return req, files, nil
}

// serve handles one connection.
func (b *actionBroker) serve(conn *net.UnixConn) {
	conn.SetDeadline(time.Now().Add(actionRequestTimeout)) //nolint:errcheck
	read := make(chan struct{})
	go func() { // an idle connection must not hold up the end of the run
		select {
		case <-b.stop:
			conn.SetReadDeadline(time.Now()) //nolint:errcheck
		case <-read:
		}
	}()
	req, files, err := readActionRequest(conn)
	close(read)
	closeFiles := func() {
		for _, f := range files {
			f.Close() //nolint:errcheck
		}
		files = nil
	}
	defer closeFiles()
	if err != nil {
		writeActionReply(conn, actionReply{Error: err.Error()})
		return
	}
	conn.SetDeadline(time.Time{}) //nolint:errcheck

	switch req.Op {
	case "list":
		names := make([]string, 0, len(b.actions))
		for name := range b.actions {
			names = append(names, name)
		}
		sort.Strings(names)
		writeActionReply(conn, actionReply{Actions: names})
	case "run":
		a := b.actions[req.Action]
		if a == nil {
			writeActionReply(conn, actionReply{Error: fmt.Sprintf("action %q is not granted to this run", req.Action)})
			return
		}
		if len(files) != 3 {
			writeActionReply(conn, actionReply{Error: "expected stdin, stdout, and stderr"})
			return
		}
		b.run(conn, req, a, files, closeFiles)
	default:
		writeActionReply(conn, actionReply{Error: fmt.Sprintf("unknown request %q", req.Op)})
	}
}

// run starts the action and reports its exit code. It is stopped when its
// timeout passes, the caller disconnects, or the run ends: SIGTERM to the
// process tree, then SIGKILL after the grace period.
func (b *actionBroker) run(conn *net.UnixConn, req actionRequest, a *workspace.Action, stdio []*os.File, closeStdio func()) {
	tree, edits, err := b.approved(req.Action)
	if err != nil {
		writeActionReply(conn, actionReply{Error: fmt.Sprintf("action %q may not run: %v", req.Action, err)})
		return
	}
	fmt.Fprint(stdio[2], actionEditWarning(a, edits)) //nolint:errcheck // the caller may have closed it
	argv := make([]string, 0, len(a.Run)+len(req.Args))
	for _, s := range a.Run {
		argv = append(argv, workspace.ExpandHookArg(s, b.root, tree))
	}
	argv = append(argv, req.Args...)
	began := time.Now()
	finish := func(code int, detail string) {
		outcome := fmt.Sprintf("exit=%d", code)
		if detail != "" {
			outcome += " detail=" + detail
		}
		if b.log != nil {
			b.log.ActionRun(b.tool, req.Action, outcome, time.Since(began), argv)
		}
	}
	bin, lerr := workspace.LookHookBinary(argv[0])
	if lerr != nil {
		err = lerr
		finish(127, "not_found")
		writeActionReply(conn, actionReply{Error: err.Error()})
		return
	}
	cmd := exec.Command(bin)
	cmd.Args = argv
	cmd.Dir = b.root
	if a.Cwd != "" {
		cmd.Dir = workspace.ExpandHookArg(a.Cwd, b.root, tree)
	}
	cmd.Env = actionEnv(os.Environ(), req.Env, req.Action, tree, a, b)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdio[0], stdio[1], stdio[2]
	// Its own session: the action is not the terminal's, and the group is
	// how the whole tree is signalled. Pdeathsig covers a SIGKILLed launcher.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		finish(126, "start_failed")
		writeActionReply(conn, actionReply{Error: fmt.Sprintf("start action %q: %v", req.Action, err)})
		return
	}
	closeStdio() // the child has its copies

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	disconnected := make(chan struct{})
	go func() {
		io.Copy(io.Discard, conn) //nolint:errcheck // ends when the caller goes, or serve closes conn
		close(disconnected)
	}()
	h := a.Hook()
	timer := time.NewTimer(h.TimeoutDuration())
	defer timer.Stop()

	pid := cmd.Process.Pid
	detail := ""
	var kill <-chan time.Time
	stopping := func(why string) {
		if detail != "" {
			return
		}
		detail = why
		signalActionTree(pid, syscall.SIGTERM)
		kill = time.After(b.grace)
	}
	stop, gone := b.stop, (<-chan struct{})(disconnected)
	for {
		select {
		case err := <-done:
			code := exitCode(err, false)
			if detail != "" {
				signalActionTree(pid, syscall.SIGKILL)
			}
			finish(code, detail)
			writeActionReply(conn, actionReply{Exit: &code})
			return
		case <-timer.C:
			stopping("timeout")
		case <-gone:
			gone = nil
			stopping("disconnected")
		case <-stop:
			stop = nil
			stopping("run_ended")
		case <-kill:
			kill = nil
			signalActionTree(pid, syscall.SIGKILL)
		}
	}
}

// signalActionTree signals the action's process group, which holds orphans
// too, and its descendants, which holds any that left the group.
func signalActionTree(pid int, sig syscall.Signal) {
	syscall.Kill(-pid, sig) //nolint:errcheck // it may have exited meanwhile
	for _, p := range sandbox.Descendants(pid, sandbox.ReadChildren) {
		syscall.Kill(p, sig) //nolint:errcheck
	}
}

// actionEnv is an action's environment: the user's own, the caller's when the
// action asks for it, what pshield tells it about the run (never the token),
// then the action's env: values. exec uses the last value of a duplicated key.
func actionEnv(host, caller []string, name, tree string, a *workspace.Action, b *actionBroker) []string {
	env := make([]string, 0, len(host)+len(caller)+8)
	for _, e := range host {
		if k, _, _ := strings.Cut(e, "="); k != policy.SandboxEnvVar {
			env = append(env, e)
		}
	}
	if a.PassCallerEnv {
		env = append(env, callerEnv(caller)...)
	}
	env = append(env,
		"PSHIELD_ACTION="+name,
		"PSHIELD_TOOL="+b.tool,
		"PSHIELD_PROJECT_ROOT="+b.root,
		"PSHIELD_RUN="+b.runID,
	)
	keys := make([]string, 0, len(a.Env))
	for k := range a.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+workspace.ExpandHookArg(a.Env[k], b.root, tree))
	}
	return env
}

// callerEnv keeps what a pass_caller_env action takes from the sandbox: not
// pshield's own variables, and not the proxy settings, which name the
// sandbox's bridge and mean nothing outside it.
func callerEnv(caller []string) []string {
	var out []string
	for _, e := range caller {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || k == policy.SandboxEnvVar || strings.HasPrefix(k, "PSHIELD_") {
			continue
		}
		switch strings.ToLower(k) {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		}
		out = append(out, e)
	}
	return out
}

// runActionsCommand handles "pshield actions [list]" and "pshield actions run
// NAME [ARG...]", inside a sandbox.
func runActionsCommand(args []string) int {
	return actionsClient(filepath.Join(actionDirInSandbox, actionSocketName), args)
}

func actionsClient(sock string, args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: pshield actions [list]")
		fmt.Fprintln(os.Stderr, "       pshield actions run NAME [ARG...]")
		return actionFailed
	}
	var req actionRequest
	switch {
	case len(args) == 0 || (len(args) == 1 && args[0] == "list"):
		req.Op = "list"
	case len(args) >= 2 && args[0] == "run":
		// Everything after the name is the action's, flags included.
		req = actionRequest{Op: "run", Action: args[1], Args: args[2:], Env: os.Environ()}
	default:
		return usage()
	}
	if os.Getenv(policy.SandboxEnvVar) == "" && sock == filepath.Join(actionDirInSandbox, actionSocketName) {
		fmt.Fprintln(os.Stderr, "pshield actions: not inside a pshield sandbox; outside one, run the script directly")
		return actionFailed
	}
	addr := &net.UnixAddr{Name: sock, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "pshield actions: this run was granted no actions (see append.actions in the workspace's .pshield config)")
		} else {
			fmt.Fprintf(os.Stderr, "pshield actions: connect: %v\n", err)
		}
		return actionFailed
	}
	defer conn.Close() //nolint:errcheck

	var rights []byte
	if req.Op == "run" {
		rights = syscall.UnixRights(0, 1, 2)
	}
	if _, _, err := conn.WriteMsgUnix([]byte{0}, rights, nil); err != nil {
		fmt.Fprintf(os.Stderr, "pshield actions: send: %v\n", err)
		return actionFailed
	}
	data, err := json.Marshal(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield actions: %v\n", err)
		return actionFailed
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "pshield actions: send: %v\n", err)
		return actionFailed
	}

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "pshield actions: the launcher went away: %v\n", err)
		return actionFailed
	}
	var reply actionReply
	if err := json.Unmarshal(line, &reply); err != nil {
		fmt.Fprintf(os.Stderr, "pshield actions: bad reply: %v\n", err)
		return actionFailed
	}
	if reply.Error != "" {
		fmt.Fprintf(os.Stderr, "pshield actions: %s\n", reply.Error)
		return actionFailed
	}
	if req.Op == "list" {
		for _, name := range reply.Actions {
			fmt.Println(name)
		}
		return 0
	}
	if reply.Exit == nil {
		fmt.Fprintln(os.Stderr, "pshield actions: bad reply: no exit code")
		return actionFailed
	}
	return *reply.Exit
}

// actionEditWarning tells the caller that edits in the project tree are not
// what is about to run, and how to run them.
func actionEditWarning(a *workspace.Action, edits []string) string {
	if len(edits) == 0 {
		return ""
	}
	var b strings.Builder
	script, _ := a.ScriptPath()
	testable := false
	for _, rel := range edits {
		fmt.Fprintf(&b, "pshield: %s has edits that are not approved; running the approved version.\n", rel)
		testable = testable || rel == script
	}
	if testable {
		fmt.Fprintf(&b, "  Test your edits in this sandbox with: PSHIELD= %s\n", script)
	}
	b.WriteString("  Approve them with: sudo pshield workspace actions allow\n")
	return b.String()
}

// approvedAction is the broker's check: the approvals as they are now, against
// the definitions this run launched with.
func approvedAction(configDir, root string, cfg *workspace.Config) func(string) (string, []string, error) {
	return func(name string) (string, []string, error) {
		defaults, err := policy.LoadDefaults(configDir)
		if err != nil {
			return "", nil, err
		}
		if !defaults.ActionsEnabled() {
			return "", nil, errors.New("workspace actions are disabled (workspace_actions: false in config.yaml)")
		}
		approvals := defaults.ActionsApproved[root]
		tree, err := cfg.CheckAction(configDir, root, name, approvals)
		if err != nil {
			var he *workspace.HookError
			if errors.As(err, &he) && he.Hint != "" {
				return "", nil, fmt.Errorf("%s; %s", he.Reason, he.Hint)
			}
			return "", nil, err
		}
		return tree, cfg.ActionEdits(root, name, approvals), nil
	}
}

// checkActions decides whether every granted action may run. On refusal it
// prints why and what to do: the command does not launch. It returns a
// warning for each locked file edited since approval, which does not stop
// anything: the approved copy is what runs.
func checkActions(configDir string, defaults *policy.DefaultsConfig, cfg *workspace.Config, names []string, root string, log *debuglog.Client, tool string) ([]string, bool) {
	refuse := func(name, detail, reason, hint string) ([]string, bool) {
		fmt.Fprintf(os.Stderr, "pshield: action %q may not run, so %s was not started:\n", name, tool)
		fmt.Fprintf(os.Stderr, "  %s\n", reason)
		if hint != "" {
			fmt.Fprintf(os.Stderr, "  %s\n", hint)
		}
		if log != nil {
			log.ActionRefused(tool, name, detail, reason)
		}
		return nil, false
	}
	var warnings []string
	approvals := defaults.ActionsApproved[root]
	for _, name := range names {
		if !defaults.ActionsEnabled() {
			return refuse(name, "disabled", "workspace actions are disabled (workspace_actions: false in config.yaml)", "")
		}
		if _, err := cfg.CheckAction(configDir, root, name, approvals); err != nil {
			var he *workspace.HookError
			if errors.As(err, &he) {
				return refuse(name, "not_approved", he.Reason, he.Hint)
			}
			return refuse(name, "not_approved", err.Error(), "")
		}
		if err := cfg.CheckActionForward(root, name); err != nil {
			var fe *workspace.ForwardError
			hint := "add it near the top of the script: " + workspace.ForwardLine(name)
			if errors.As(err, &fe) && !fe.Missing {
				hint = ""
			} else {
				hint += "\n  or let pshield add it: sudo pshield workspace actions allow"
			}
			return refuse(name, "no_forward_line", err.Error(), hint)
		}
		for _, rel := range cfg.ActionEdits(root, name, approvals) {
			warnings = append(warnings, fmt.Sprintf("action %s: %s has edits that are not approved; the approved version will run", name, rel))
		}
	}
	return warnings, true
}
