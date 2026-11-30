// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package dbus

import (
	"bufio"
	"io"
	"regexp"
	"strings"
	"time"
)

// Verdicts logged for each D-Bus message, derived from xdg-dbus-proxy's --log
// output (flatpak-proxy.c). The proxy prints a header line per message and,
// only when it intervenes, a verdict line right after it.
const (
	// VerdictPassed: forwarded unchanged (no verdict line).
	VerdictPassed = "passed"
	// VerdictDenied: the name is visible but the policy forbids the call
	// ("*DENIED*"); a call expecting a reply gets AccessDenied.
	VerdictDenied = "denied"
	// VerdictHidden: the policy does not let the client see the name
	// ("*HIDDEN*"), so it is answered as if the name did not exist. A
	// GetNameOwner/NameHasOwner for such a name is logged only as
	// "Filtering message due to arg0 ..." and is hidden as well.
	VerdictHidden = "hidden"
	// VerdictDropped: a signal from the bus was not delivered to the client
	// ("*FILTERED IN*", despite the name).
	VerdictDropped = "dropped"
	// VerdictSkipped: a reply to one of the proxy's own requests, or to a
	// filtered one, was not forwarded ("*SKIPPED*").
	VerdictSkipped = "skipped"
	// VerdictRewritten: a reply replaced by the error the proxy answers a
	// denied or hidden call with ("*REWRITTEN*").
	VerdictRewritten = "rewritten"
	// VerdictUnexpected: a reply nobody asked for, dropped ("*Unexpected reply*").
	VerdictUnexpected = "unexpected"
	// VerdictNote: any other output, such as the proxy's own warnings.
	VerdictNote = "note"
)

// Routine reports whether a verdict is ordinary traffic: a message passed
// unchanged, or the proxy's own bookkeeping (a skipped or unexpected reply,
// the error reply it synthesizes for a refusal that is already logged). Most
// of a session's messages are routine, so pshield logs them only in debug
// mode; refusals (denied, hidden, dropped) and the proxy's own output
// (note) are always logged.
func Routine(verdict string) bool {
	switch verdict {
	case VerdictPassed, VerdictSkipped, VerdictRewritten, VerdictUnexpected:
		return true
	}
	return false
}

// messageHeader matches the line xdg-dbus-proxy prints for every message:
// "C<serial>: -> ..." from the client, "B<serial>: <- ..." from the bus. The
// proxy's own requests to the bus (fake AddMatch/GetNameOwner/ListNames) have
// negative serials: "C-65536: -> org.freedesktop.DBus fake AddMatch for ...".
var messageHeader = regexp.MustCompile(`^[CB]-?\d+: (->|<-) `)

var verdictLines = map[string]string{
	"*DENIED*":           VerdictDenied,
	"*DENIED* (ping)":    VerdictDenied,
	"*HIDDEN*":           VerdictHidden,
	"*HIDDEN* (ping)":    VerdictHidden,
	"*FILTERED IN*":      VerdictDropped,
	"*SKIPPED*":          VerdictSkipped,
	"*REWRITTEN*":        VerdictRewritten,
	"*Unexpected reply*": VerdictUnexpected,
}

const arg0Note = "Filtering message due to arg0 "

// logIdle is how long a message header waits for its verdict line before it
// is logged as passed. The proxy prints both in the same call, flushing after
// each, so the wait only matters for the last message before a quiet spell.
const logIdle = 100 * time.Millisecond

// forwardLog reads xdg-dbus-proxy --log output from r until EOF and calls
// logFn once per message, with the header, any notes joined by " | ", and the
// message's verdict. Lines that belong to no message go out as VerdictNote.
func forwardLog(r io.Reader, bus string, logFn LogFunc, idle time.Duration) {
	lines := make(chan string)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	emit := func(verdict, msg string) { logFn(bus, verdict, msg) }
	var m message
	var timeout <-chan time.Time
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				m.flush(emit)
				return
			}
			timeout = nil
			if m.add(line, emit) {
				timeout = time.After(idle)
			}
		case <-timeout:
			m.flush(emit)
			timeout = nil
		}
	}
}

// message assembles one message's lines.
type message struct {
	header  string
	notes   []string
	verdict string
}

// add takes the next output line and reports whether a message is still
// waiting for its verdict.
func (m *message) add(line string, emit func(verdict, msg string)) bool {
	if messageHeader.MatchString(line) {
		m.flush(emit)
		m.header = line
		return true
	}
	if m.header == "" {
		emit(VerdictNote, line)
		return false
	}
	if v, ok := verdictLines[line]; ok {
		m.verdict = v
		m.flush(emit)
		return false
	}
	m.notes = append(m.notes, line)
	return true
}

func (m *message) flush(emit func(verdict, msg string)) {
	if m.header == "" {
		return
	}
	verdict := m.verdict
	if verdict == "" {
		verdict = VerdictPassed
		for _, n := range m.notes {
			if strings.HasPrefix(n, arg0Note) {
				verdict = VerdictHidden
			}
		}
	}
	emit(verdict, strings.Join(append([]string{m.header}, m.notes...), " | "))
	*m = message{}
}
