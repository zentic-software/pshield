// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package banner renders the pshield startup banner with box-drawing
// characters and optional ANSI color when stderr is a terminal.
package banner

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
	"unsafe"
)

// ANSI escape sequences.
const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	blue   = "\033[34m"
	cyan   = "\033[36m"
	orange = "\033[38;5;208m"
)

// isTerminal reports whether fd is a terminal.
func isTerminal(fd int) bool {
	var termios syscall.Termios
	_, _, err := syscall.Syscall6(
		syscall.SYS_IOCTL, uintptr(fd),
		uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&termios)),
		0, 0, 0,
	)
	return err == 0
}

// shield is a single-width UTF-8 character used in the banner title line.
const shield = "◈"

// displayWidth returns the column width of s assuming all runes are
// single-width. This holds for the latin/box-drawing/arrow characters used
// by the banner; using rune count instead of byte count is what keeps the
// right edge aligned when the content contains non-ASCII (e.g. →).
func displayWidth(s string) int { return utf8.RuneCountInString(s) }

// Print writes the startup banner to w. color controls whether ANSI
// escapes are emitted. Lines are collected from the info slice; each
// entry becomes its own line inside the box.
//
// Example output (with color stripped):
//
//	┌─ ◈ pshield ──────────────────────┐
//	│  sandboxing claude                │
//	│  profile: /usr/local/share/...    │
//	│  sandbox->host: [7160]            │
//	│  logs:    journalctl ... | grep X │
//	└───────────────────────────────────┘
func Print(w io.Writer, color bool, lines []string) {
	// Determine box width: max line length + padding.
	const pad = 2 // spaces on each side of content
	maxLen := 0
	for _, l := range lines {
		if w := displayWidth(l); w > maxLen {
			maxLen = w
		}
	}

	// Title without ANSI for width calculation.
	titlePlain := " " + shield + " pshield "
	titleDisplayWidth := displayWidth(titlePlain)

	innerWidth := maxLen + pad*2
	if titleDisplayWidth+2 > innerWidth { // +2 for "─ " and " ─"
		innerWidth = titleDisplayWidth + 2
	}

	// Helpers for colored output.
	box := func(s string) string {
		if color {
			return blue + s + reset
		}
		return s
	}
	titleStr := func() string {
		if color {
			return " " + bold + cyan + shield + " pshield" + reset + " "
		}
		return titlePlain
	}

	// Top border: ┌─ ◈ pshield ───...───┐
	topAfterTitle := innerWidth - titleDisplayWidth - 1 // -1 for the leading "─"
	if topAfterTitle < 1 {
		topAfterTitle = 1
	}
	fmt.Fprintf(w, "%s%s%s%s%s\n",
		box("┌─"), titleStr(), box(strings.Repeat("─", topAfterTitle)), box("┐"), "")

	// Content lines.
	for _, l := range lines {
		padding := innerWidth - pad - displayWidth(l)
		if padding < 0 {
			padding = 0
		}
		content := l
		if color {
			content = dim + l + reset
		}
		fmt.Fprintf(w, "%s  %s%s%s\n",
			box("│"), content, strings.Repeat(" ", padding), box("│"))
	}

	// Bottom border.
	fmt.Fprintf(w, "%s%s\n", box("└"+strings.Repeat("─", innerWidth)+"┘"), "")
}

// Sandbox prints the sandbox-start banner to stderr. commandRule is the
// workspace commands[].match pattern that applied, or "" for none. actions
// are the workspace actions granted to the run.
func Sandbox(toolName, profilePath, commandRule, runID string, sandboxToHost, hostToSandbox []int, actions []string) {
	color := isTerminal(int(os.Stderr.Fd()))
	Print(os.Stderr, color, sandboxLines(toolName, profilePath, commandRule, runID, sandboxToHost, hostToSandbox, actions))
}

func sandboxLines(toolName, profilePath, commandRule, runID string, sandboxToHost, hostToSandbox []int, actions []string) []string {
	var lines []string
	lines = append(lines, "sandboxing "+toolName)
	lines = append(lines, "profile: "+profilePath)
	if commandRule != "" {
		lines = append(lines, "command rule: "+commandRule)
	}
	if len(sandboxToHost) > 0 {
		lines = append(lines, fmt.Sprintf("sandbox->host: %v", sandboxToHost))
	}
	if len(hostToSandbox) > 0 {
		lines = append(lines, fmt.Sprintf("host->sandbox: %v", hostToSandbox))
	}
	if len(actions) > 0 {
		lines = append(lines, "actions: "+strings.Join(actions, ", "))
	}
	lines = append(lines, "logs:    journalctl --user -u pshield-service | grep "+runID)
	return lines
}

// Bypass prints the bypass banner to stderr.
func Bypass(toolName string, args []string) {
	color := isTerminal(int(os.Stderr.Fd()))
	line := "bypassing sandbox for: " + toolName
	if len(args) > 0 {
		line += " " + strings.Join(args, " ")
	}
	Print(os.Stderr, color, []string{line})
}

// ForcedArgs prints the forced-args banner to stderr.
func ForcedArgs(toolName string, origArgs, forcedArgs, allArgs []string) {
	color := isTerminal(int(os.Stderr.Fd()))
	lines := []string{
		"forced args appended: " + strings.Join(forcedArgs, " "),
		"original: " + toolName + " " + strings.Join(origArgs, " "),
		"modified: " + toolName + " " + strings.Join(allArgs, " "),
	}
	Print(os.Stderr, color, lines)
}

// Info prints a single informational line inside a banner to stderr.
func Info(msg string) {
	color := isTerminal(int(os.Stderr.Fd()))
	Print(os.Stderr, color, []string{msg})
}

// Warning prints a single warning line to stderr formatted as
// "[pshield] WARNING: <msg>". When stderr is a terminal, the WARNING:
// prefix is rendered in orange.
func Warning(msg string) {
	if isTerminal(int(os.Stderr.Fd())) {
		fmt.Fprintf(os.Stderr, "[pshield] %sWARNING:%s %s\n", orange, reset, msg)
		return
	}
	fmt.Fprintf(os.Stderr, "[pshield] WARNING: %s\n", msg)
}
