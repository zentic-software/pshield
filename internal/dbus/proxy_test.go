// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package dbus

import (
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func TestBuildProxyArgs_SessionWithTalkAndSee(t *testing.T) {
	bus := &policy.DBusBusConfig{
		Talk: []string{"org.freedesktop.portal.OpenURI", "org.freedesktop.portal.FileChooser"},
		See:  []string{"org.freedesktop.portal.Desktop"},
	}
	args := buildProxyArgs("/run/user/1000/bus", "/tmp/filtered-bus", bus)
	joined := strings.Join(args, " ")

	expected := []string{
		"/run/user/1000/bus",
		"/tmp/filtered-bus",
		"--filter",
		"--talk=org.freedesktop.portal.OpenURI",
		"--talk=org.freedesktop.portal.FileChooser",
		"--see=org.freedesktop.portal.Desktop",
	}
	for _, e := range expected {
		if !strings.Contains(joined, e) {
			t.Errorf("expected %q in args, got: %v", e, args)
		}
	}
}

func TestBuildProxyArgs_SystemWithCall(t *testing.T) {
	bus := &policy.DBusBusConfig{
		Talk: []string{"org.bluez"},
		Call: []string{"org.bluez.Adapter1.StartDiscovery"},
	}
	args := buildProxyArgs("/var/run/dbus/system_bus_socket", "/tmp/system-bus", bus)
	joined := strings.Join(args, " ")

	if !strings.Contains(joined, "--talk=org.bluez") {
		t.Errorf("missing --talk=org.bluez in args: %v", args)
	}
	if !strings.Contains(joined, "--call=org.bluez.Adapter1.StartDiscovery") {
		t.Errorf("missing --call in args: %v", args)
	}
}

func TestBuildProxyArgs_EmptyBus(t *testing.T) {
	bus := &policy.DBusBusConfig{}
	args := buildProxyArgs("/run/user/1000/bus", "/tmp/filtered-bus", bus)

	// Should still have bus addr, socket, and --filter (everything blocked).
	if len(args) != 3 {
		t.Errorf("expected 3 args for empty bus config, got %d: %v", len(args), args)
	}
	if args[2] != "--filter" {
		t.Errorf("expected --filter, got %q", args[2])
	}
}

func TestBuildLogOnlyArgs(t *testing.T) {
	args := buildLogOnlyArgs("/run/user/1000/bus", "/tmp/filtered-bus")

	// Passthrough mode: bus addr and socket only, no --filter.
	if len(args) != 2 {
		t.Fatalf("expected 2 args for log-only mode, got %d: %v", len(args), args)
	}
	if args[0] != "/run/user/1000/bus" {
		t.Errorf("args[0] = %q, want /run/user/1000/bus", args[0])
	}
	if args[1] != "/tmp/filtered-bus" {
		t.Errorf("args[1] = %q, want /tmp/filtered-bus", args[1])
	}
}

func TestBuildProxyArgs_Order(t *testing.T) {
	bus := &policy.DBusBusConfig{
		Talk: []string{"org.a"},
		See:  []string{"org.b"},
		Call: []string{"org.c.Method"},
	}
	args := buildProxyArgs("unix:path=/bus", "/filtered", bus)

	// First three args must be: bus addr, filtered socket, --filter
	if args[0] != "unix:path=/bus" {
		t.Errorf("args[0] = %q, want unix:path=/bus", args[0])
	}
	if args[1] != "/filtered" {
		t.Errorf("args[1] = %q, want /filtered", args[1])
	}
	if args[2] != "--filter" {
		t.Errorf("args[2] = %q, want --filter", args[2])
	}
}

func TestSessionBusAddr_FromEnv(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
	addr := sessionBusAddr("/run/user/9999")
	if addr != "unix:path=/run/user/1000/bus" {
		t.Errorf("got %q, want unix:path=/run/user/1000/bus", addr)
	}
}

func TestSessionBusAddr_AbstractSocket(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:abstract=/tmp/dbus-xyz123")
	addr := sessionBusAddr("/run/user/1000")
	if addr != "unix:abstract=/tmp/dbus-xyz123" {
		t.Errorf("got %q, want unix:abstract=/tmp/dbus-xyz123", addr)
	}
}

func TestSessionBusAddr_MultipleAddresses(t *testing.T) {
	// D-Bus addresses can be semicolon-separated; use only the first.
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus;unix:abstract=/tmp/fallback")
	addr := sessionBusAddr("/run/user/1000")
	if addr != "unix:path=/run/user/1000/bus" {
		t.Errorf("got %q, want unix:path=/run/user/1000/bus", addr)
	}
}

func TestSessionBusAddr_Fallback(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	addr := sessionBusAddr("/run/user/1000")
	if addr != "unix:path=/run/user/1000/bus" {
		t.Errorf("got %q, want unix:path=/run/user/1000/bus", addr)
	}
}
