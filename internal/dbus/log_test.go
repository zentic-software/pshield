// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package dbus

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zentic-software/pshield/internal/policy"
)

// TestMain doubles as a fake xdg-dbus-proxy: the Start test runs this binary
// through a symlink of that name.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "xdg-dbus-proxy" {
		fakeProxy(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

// fakeProxy prints --log output the way xdg-dbus-proxy does (stdout, one
// write per line) and a warning on stderr, then creates the socket path and
// waits to be killed. The output comes first, so it is in the pipe by the
// time Start sees the socket.
func fakeProxy(args []string) {
	for _, a := range args {
		if a == "--log" {
			fmt.Println("C1: -> org.freedesktop.DBus call org.freedesktop.DBus.Hello at /org/freedesktop/DBus")
			fmt.Println("C2: -> org.freedesktop.Notifications call org.freedesktop.Notifications.Notify at /org/freedesktop/Notifications")
			fmt.Println("*HIDDEN* (ping)")
			fmt.Println("C3: -> org.freedesktop.portal.Desktop call org.freedesktop.portal.OpenURI.OpenURI at /org/freedesktop/portal/desktop")
		}
	}
	fmt.Fprintln(os.Stderr, "fake-proxy warning")
	if len(args) < 2 || os.WriteFile(args[1], nil, 0o600) != nil {
		os.Exit(2)
	}
	time.Sleep(time.Hour)
}

type collected struct {
	mu   sync.Mutex
	recs []string
}

func (c *collected) log(bus, verdict, msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recs = append(c.recs, bus+" "+verdict+" "+msg)
}

func (c *collected) get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.recs...)
}

// Each message becomes one record with its verdict; the line formats are
// xdg-dbus-proxy's (flatpak-proxy.c).
func TestForwardLog_OneRecordPerMessage(t *testing.T) {
	out := strings.Join([]string{
		"Invalid AUTH line, aborting",
		"C1: -> org.freedesktop.DBus call org.freedesktop.DBus.Hello at /org/freedesktop/DBus",
		// The proxy's own requests: negative serials, replies skipped.
		"C-65536: -> org.freedesktop.DBus fake AddMatch for org.freedesktop.portal.Desktop",
		"B3: <- org.freedesktop.DBus return from C-65536",
		"*SKIPPED*",
		"C2: -> org.freedesktop.Notifications call org.freedesktop.Notifications.Notify at /org/freedesktop/Notifications",
		"*HIDDEN* (ping)",
		"C3: -> org.example.Visible call org.example.Visible.Write at /",
		"Filtering message due to arg0 org.example.Visible, policy: 1 (required 2)",
		"*DENIED*",
		"C4: -> org.freedesktop.DBus call org.freedesktop.DBus.GetNameOwner at /org/freedesktop/DBus",
		"Filtering message due to arg0 org.gnome.SessionManager, policy: 0 (required 1)",
		"B5: <- :1.7 return from C2",
		"*REWRITTEN*",
		"B6: <- all signal org.example.Foo.Changed at /foo",
		"*FILTERED IN*",
		"B7: <- :1.7 return from C9",
		"*Unexpected reply*",
		"C8: -> org.freedesktop.portal.Desktop call org.freedesktop.portal.OpenURI.OpenURI at /org/freedesktop/portal/desktop",
	}, "\n") + "\n"
	var c collected
	forwardLog(strings.NewReader(out), "session", c.log, time.Hour)
	want := []string{
		"session note Invalid AUTH line, aborting",
		"session passed C1: -> org.freedesktop.DBus call org.freedesktop.DBus.Hello at /org/freedesktop/DBus",
		"session passed C-65536: -> org.freedesktop.DBus fake AddMatch for org.freedesktop.portal.Desktop",
		"session skipped B3: <- org.freedesktop.DBus return from C-65536",
		"session hidden C2: -> org.freedesktop.Notifications call org.freedesktop.Notifications.Notify at /org/freedesktop/Notifications",
		"session denied C3: -> org.example.Visible call org.example.Visible.Write at / | Filtering message due to arg0 org.example.Visible, policy: 1 (required 2)",
		"session hidden C4: -> org.freedesktop.DBus call org.freedesktop.DBus.GetNameOwner at /org/freedesktop/DBus | Filtering message due to arg0 org.gnome.SessionManager, policy: 0 (required 1)",
		"session rewritten B5: <- :1.7 return from C2",
		"session dropped B6: <- all signal org.example.Foo.Changed at /foo",
		"session unexpected B7: <- :1.7 return from C9",
		// The last message has no verdict line; EOF logs it.
		"session passed C8: -> org.freedesktop.portal.Desktop call org.freedesktop.portal.OpenURI.OpenURI at /org/freedesktop/portal/desktop",
	}
	if got := c.get(); !reflect.DeepEqual(got, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A message whose verdict line never comes is logged after the idle wait,
// not held until the next message or EOF.
func TestForwardLog_IdleFlush(t *testing.T) {
	r, w := io.Pipe()
	var c collected
	done := make(chan struct{})
	go func() {
		forwardLog(r, "system", c.log, 20*time.Millisecond)
		close(done)
	}()
	fmt.Fprintln(w, "C1: -> org.bluez call org.freedesktop.DBus.ObjectManager.GetManagedObjects at /")
	deadline := time.Now().Add(2 * time.Second)
	for len(c.get()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := c.get(); len(got) != 1 || !strings.HasPrefix(got[0], "system passed C1: -> org.bluez") {
		t.Errorf("records before EOF = %q", got)
	}
	w.Close()
	<-done
	if got := c.get(); len(got) != 1 {
		t.Errorf("EOF logged the message again: %q", got)
	}
}

// Start reads the --log output from stdout (where xdg-dbus-proxy prints it),
// and nothing the proxy wrote is lost when Stop kills it.
func TestStart_LogsEveryMessage(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(exe, filepath.Join(bin, "xdg-dbus-proxy")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")

	var c collected
	p, err := Start(&policy.DBusConfig{Session: &policy.DBusBusConfig{Talk: []string{"org.freedesktop.portal.Desktop"}}}, t.TempDir(), c.log)
	if err != nil {
		t.Fatal(err)
	}
	p.Stop()

	got := c.get()
	sort.Strings(got) // stdout and stderr are read concurrently
	want := []string{
		"session hidden C2: -> org.freedesktop.Notifications call org.freedesktop.Notifications.Notify at /org/freedesktop/Notifications",
		"session note fake-proxy warning",
		"session passed C1: -> org.freedesktop.DBus call org.freedesktop.DBus.Hello at /org/freedesktop/DBus",
		"session passed C3: -> org.freedesktop.portal.Desktop call org.freedesktop.portal.OpenURI.OpenURI at /org/freedesktop/portal/desktop",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Refusals and the proxy's own output are always logged; everything else
// only in debug mode.
func TestRoutine(t *testing.T) {
	for v, want := range map[string]bool{
		VerdictPassed: true, VerdictSkipped: true, VerdictRewritten: true, VerdictUnexpected: true,
		VerdictDenied: false, VerdictHidden: false, VerdictDropped: false, VerdictNote: false,
	} {
		if Routine(v) != want {
			t.Errorf("Routine(%q) = %v, want %v", v, !want, want)
		}
	}
}
