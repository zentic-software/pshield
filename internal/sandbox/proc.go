// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// ProcID identifies a process across PID reuse: its PID and its start time
// (clock ticks after boot, field 22 of /proc/<pid>/stat). A PID that is
// recycled for another process gets a different start time.
type ProcID struct {
	PID   int
	Start uint64
}

// ReadProcID reads pid's identity from /proc.
func ReadProcID(pid int) (ProcID, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcID{}, err
	}
	state, start, err := parseStat(string(data))
	if err != nil {
		return ProcID{}, fmt.Errorf("/proc/%d/stat: %w", pid, err)
	}
	if state == "Z" || state == "X" {
		return ProcID{}, fmt.Errorf("process %d has exited", pid)
	}
	return ProcID{PID: pid, Start: start}, nil
}

// SelfProcID is the calling process's identity.
func SelfProcID() (ProcID, error) { return ReadProcID(os.Getpid()) }

// Alive reports whether the process p names is still running: the PID exists,
// is not a zombie, and has the same start time.
func (p ProcID) Alive() bool {
	if p.PID <= 0 {
		return false
	}
	q, err := ReadProcID(p.PID)
	return err == nil && q.Start == p.Start
}

// parseStat returns the state (field 3) and start time (field 22) from the
// contents of /proc/<pid>/stat. The command name (field 2) is in parentheses
// and may itself contain spaces and parentheses, so fields are counted after
// its last ")".
func parseStat(s string) (state string, start uint64, err error) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", 0, fmt.Errorf("malformed stat")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return "", 0, fmt.Errorf("malformed stat: %d fields after the command", len(f))
	}
	start, err = strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("start time: %w", err)
	}
	return f[0], start, nil
}

// Descendants lists every process below root, parents before children,
// using children(pid) for one level (ReadChildren in production).
func Descendants(root int, children func(int) []int) []int {
	var out []int
	queue := children(root)
	seen := map[int]bool{root: true}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		queue = append(queue, children(p)...)
	}
	return out
}

// ReadChildren returns pid's children from /proc/<pid>/task/*/children (one
// file per thread; CONFIG_PROC_CHILDREN, enabled in distribution kernels).
func ReadChildren(pid int) []int {
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil
	}
	var out []int
	for _, t := range tasks {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/children", pid, t.Name()))
		if err != nil {
			continue
		}
		out = append(out, ParsePIDs(string(data))...)
	}
	return out
}

// ParsePIDs parses a whitespace-separated PID list, skipping anything else.
func ParsePIDs(s string) []int {
	var out []int
	for _, f := range strings.Fields(s) {
		if n, err := strconv.Atoi(f); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

// KillTree sends SIGKILL to every descendant of the sandbox's init and to the
// init itself, provided p still names the same process. With a PID namespace,
// killing the init takes the whole namespace down; walking the tree also
// covers share: [pid]. It returns how many processes were signalled.
func KillTree(p ProcID) int {
	if !p.Alive() {
		return 0
	}
	n := 0
	for _, c := range Descendants(p.PID, ReadChildren) {
		if syscall.Kill(c, syscall.SIGKILL) == nil {
			n++
		}
	}
	if syscall.Kill(p.PID, syscall.SIGKILL) == nil {
		n++
	}
	return n
}
