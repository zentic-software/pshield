// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// LeaseExt names a run's lease file in tokenDir: <token>.lease.
const LeaseExt = ".lease"

// Lease records who owns a run, the pshield launcher, and the processes that
// make up its sandbox. pshield-service honours the run's token only while the
// launcher is alive, and when it is not (a SIGKILLed pshield cannot clean
// up), revokes the run and kills every process under the recorded ones.
//
// The launcher writes the lease before every other file of the run and
// removes it last, so a token never exists without its lease. It records
// bwrap right after starting it and the sandbox's init once bwrap reports it,
// so only the moment between fork and that first rewrite goes unrecorded.
// With share: [pid] a Ctrl-C kills the init and orphans the tool, which
// pshield then adopts; adopted processes are recorded too, within pshield's
// 50 ms check interval.
type Lease struct {
	Launcher ProcID
	Bwrap    ProcID   // the outer bwrap; zero until started
	Sandbox  ProcID   // the sandbox's init; zero until bwrap reports it
	Adopted  []ProcID // orphans pshield has adopted (share: [pid])
}

// Kill SIGKILLs every process under the lease's bwrap, sandbox init, and
// adopted processes, and those processes themselves (each only if its start
// time still matches). It returns how many processes were signalled.
func (l Lease) Kill() int {
	n := KillTree(l.Bwrap) + KillTree(l.Sandbox)
	for _, p := range l.Adopted {
		n += KillTree(p)
	}
	return n
}

// WriteLease writes (or replaces) the run's lease atomically: a temporary
// file named with a leading dot, which the service's sweep skips, then a
// rename.
//
//	launcher <pid> <start>
//	bwrap <pid> <start>
//	sandbox <pid> <start>
//	adopted <pid> <start>   (one line each)
func WriteLease(tokenDir, token string, l Lease) error {
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return fmt.Errorf("create token dir: %w", err)
	}
	body := fmt.Sprintf("launcher %d %d\n", l.Launcher.PID, l.Launcher.Start)
	if l.Bwrap.PID > 0 {
		body += fmt.Sprintf("bwrap %d %d\n", l.Bwrap.PID, l.Bwrap.Start)
	}
	if l.Sandbox.PID > 0 {
		body += fmt.Sprintf("sandbox %d %d\n", l.Sandbox.PID, l.Sandbox.Start)
	}
	for _, p := range l.Adopted {
		body += fmt.Sprintf("adopted %d %d\n", p.PID, p.Start)
	}
	tmp := filepath.Join(tokenDir, ".tmp-"+token+LeaseExt)
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		return fmt.Errorf("write lease: %w", withoutPath(err))
	}
	if err := os.Rename(tmp, filepath.Join(tokenDir, token+LeaseExt)); err != nil {
		os.Remove(tmp) //nolint:errcheck
		return fmt.Errorf("write lease: %w", withoutPath(err))
	}
	return nil
}

// ReadLease reads a run's lease. Errors name the run by its ID, never by
// its token.
func ReadLease(tokenDir, token string) (Lease, error) {
	data, err := os.ReadFile(filepath.Join(tokenDir, token+LeaseExt))
	if err != nil {
		return Lease{}, fmt.Errorf("lease of run %s: %w", LogRunID(token), withoutPath(err))
	}
	var l Lease
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		pid, err1 := strconv.Atoi(f[1])
		start, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil {
			return Lease{}, fmt.Errorf("lease of run %s: malformed line %q", LogRunID(token), line)
		}
		id := ProcID{PID: pid, Start: start}
		switch f[0] {
		case "launcher":
			l.Launcher = id
		case "bwrap":
			l.Bwrap = id
		case "sandbox":
			l.Sandbox = id
		case "adopted":
			l.Adopted = append(l.Adopted, id)
		}
	}
	if l.Launcher.PID <= 0 {
		return Lease{}, fmt.Errorf("lease of run %s: no launcher", LogRunID(token))
	}
	return l, nil
}

// RemoveLease deletes the lease. Safe to call even if the file is gone.
func RemoveLease(tokenDir, token string) {
	os.Remove(filepath.Join(tokenDir, token+LeaseExt)) //nolint:errcheck
}

// LeaseHeld reports whether the run's lease names a live launcher. A missing
// or unreadable lease is not held: a token is valid only with its owner alive.
func LeaseHeld(tokenDir, token string) bool {
	l, err := ReadLease(tokenDir, token)
	return err == nil && l.Launcher.Alive()
}
