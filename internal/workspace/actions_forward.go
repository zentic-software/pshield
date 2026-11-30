// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// A shell action's script carries one line that sends it to the approved copy
// when it is run inside a sandbox, and does nothing elsewhere. It is an
// ordinary committed line, so the file a sandbox sees is the file on disk.

var (
	forwardShells = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "ksh": true, "mksh": true, "zsh": true}

	forwardLineRe = regexp.MustCompile(`^\[\s+-n\s+"\$\{PSHIELD:-\}"\s+\]\s+&&\s+exec\s+pshield\s+actions\s+run\s+([a-z0-9][a-z0-9_-]*)\s+"\$@"\s*(#.*)?$`)
)

const forwardComment = "# pshield: in a sandbox this forwards to the approved copy, which runs outside it."

// ForwardLine is the line a shell action's script needs.
func ForwardLine(action string) string {
	return fmt.Sprintf(`[ -n "${PSHIELD:-}" ] && exec pshield actions run %s "$@"`, action)
}

// ForwardError says what is wrong with a script's forward line. Missing means
// pshield can add it.
type ForwardError struct {
	Missing bool
	Reason  string
}

func (e *ForwardError) Error() string { return e.Reason }

// IsShellScript reports whether data starts with a shebang naming a POSIX-like
// shell, directly or through env.
func IsShellScript(data []byte) bool {
	first, _, _ := strings.Cut(string(data), "\n")
	if !strings.HasPrefix(first, "#!") {
		return false
	}
	fields := strings.Fields(strings.TrimPrefix(first, "#!"))
	if len(fields) == 0 {
		return false
	}
	interp := filepath.Base(fields[0])
	if interp == "env" {
		interp = ""
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				interp = filepath.Base(f)
				break
			}
		}
	}
	return forwardShells[interp]
}

// CheckForwardLine verifies that a script has the forward line for one of
// names, the actions that run this script. It must start in column 0, which
// keeps it out of the usual if and function bodies. Where it sits is not
// checked: the file is the sandbox's to rewrite, and code above the line only
// runs in the sandbox, so its position protects nothing.
func CheckForwardLine(data []byte, names []string) error {
	var other *ForwardError
	for i, raw := range strings.Split(string(data), "\n") {
		m := forwardLineRe.FindStringSubmatch(strings.TrimRight(raw, " \t\r"))
		if m == nil {
			continue
		}
		for _, n := range names {
			if n == m[1] {
				return nil
			}
		}
		if other == nil {
			other = &ForwardError{Reason: fmt.Sprintf("line %d forwards to action %q, which does not run this script (%s)", i+1, m[1], strings.Join(names, ", "))}
		}
	}
	if other != nil {
		return other
	}
	return &ForwardError{Missing: true, Reason: "it has no forward line"}
}

// InsertForwardLine returns data with the forward line for action added above
// its first line of code, after the shebang and any comments, so nothing runs
// before it.
func InsertForwardLine(data []byte, action string) []byte {
	lines := strings.Split(string(data), "\n")
	at, code := 0, false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line != "" && line[0] != '#' {
			at, code = i, true
			break
		}
		if line != "" {
			at = i + 1
		}
	}
	out := append(append([]string{}, lines[:at]...), forwardComment, ForwardLine(action), "")
	if code {
		out = append(out, lines[at:]...)
	}
	return []byte(strings.Join(out, "\n"))
}

// ActionsUsing returns the actions whose script is rel, sorted. Any of them
// may be the one the script's forward line names.
func (c *Config) ActionsUsing(rel string) []string {
	var out []string
	for _, name := range c.ActionNames() {
		if p, ok := c.Actions[name].ScriptPath(); ok && p == rel {
			out = append(out, name)
		}
	}
	return out
}

// CheckActionForward verifies the forward line of the action's script as it
// is on disk. Only a shell script run directly needs one.
func (c *Config) CheckActionForward(root, name string) error {
	rel, ok := c.Actions[name].ScriptPath()
	if !ok {
		return nil
	}
	f, err := ReadLockedFile(root, rel)
	if err != nil {
		return &ForwardError{Reason: err.Error()}
	}
	if !IsShellScript(f.Data) {
		return nil
	}
	if err := CheckForwardLine(f.Data, c.ActionsUsing(rel)); err != nil {
		e := err.(*ForwardError)
		return &ForwardError{Missing: e.Missing, Reason: rel + ": " + e.Reason}
	}
	return nil
}
