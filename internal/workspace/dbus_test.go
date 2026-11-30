// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"reflect"
	"strings"
	"testing"

	"github.com/zentic-software/pshield/internal/policy"
)

func profileWithDBus() *policy.Config {
	return &policy.Config{DBus: &policy.DBusConfig{
		Session: &policy.DBusBusConfig{Talk: []string{"org.freedesktop.portal.FileChooser"}},
		System:  &policy.DBusBusConfig{Talk: []string{"org.bluez"}},
	}}
}

// append: unions each bus's lists into the profile's, and adds a bus the
// profile has none of.
func TestApply_DBusAppendUnions(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `append:
  dbus:
    session:
      talk: [org.freedesktop.portal.Desktop, org.freedesktop.portal.FileChooser]
      see: [org.freedesktop.portal.Settings]
`)
	ws, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := profileWithDBus()
	ws.Apply(cfg)
	if got, want := cfg.DBus.Session.Talk, []string{"org.freedesktop.portal.FileChooser", "org.freedesktop.portal.Desktop"}; !reflect.DeepEqual(got, want) {
		t.Errorf("session.talk = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(cfg.DBus.Session.See, []string{"org.freedesktop.portal.Settings"}) {
		t.Errorf("session.see = %v", cfg.DBus.Session.See)
	}
	if !reflect.DeepEqual(cfg.DBus.System.Talk, []string{"org.bluez"}) {
		t.Errorf("system bus changed: %v", cfg.DBus.System.Talk)
	}

	// A profile without a dbus: section gets the workspace's.
	bare := &policy.Config{}
	ws.Apply(bare)
	if bare.DBus == nil || bare.DBus.Session == nil || len(bare.DBus.Session.Talk) != 2 || bare.DBus.System != nil {
		t.Errorf("profile without dbus: got %+v", bare.DBus)
	}
}

// overwrite: replaces the D-Bus policy as a whole; dbus: {} mounts no bus.
func TestApply_DBusOverwriteReplaces(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, "overwrite:\n  dbus:\n    session:\n      talk: [org.freedesktop.portal.Desktop]\n")
	ws, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := profileWithDBus()
	ws.Apply(cfg)
	if cfg.DBus.System != nil || !reflect.DeepEqual(cfg.DBus.Session.Talk, []string{"org.freedesktop.portal.Desktop"}) {
		t.Errorf("overwrite: got session=%+v system=%+v", cfg.DBus.Session, cfg.DBus.System)
	}

	writeWSConfig(t, dir, "overwrite:\n  dbus: {}\n")
	if ws, err = LoadConfig(dir); err != nil {
		t.Fatal(err)
	}
	cfg = profileWithDBus()
	ws.Apply(cfg)
	if cfg.DBus == nil || cfg.DBus.Session != nil || cfg.DBus.System != nil {
		t.Errorf("dbus: {} should leave no bus, got %+v", cfg.DBus)
	}

	// Absent (or valueless) leaves the profile's.
	writeWSConfig(t, dir, "overwrite:\n  dbus:\n")
	if ws, err = LoadConfig(dir); err != nil {
		t.Fatal(err)
	}
	cfg = profileWithDBus()
	ws.Apply(cfg)
	if !reflect.DeepEqual(cfg, profileWithDBus()) {
		t.Errorf("valueless dbus changed the profile: %+v", cfg.DBus)
	}
}

// A command rule's append layers on the workspace-wide overwrite without
// writing through to the workspace config.
func TestApply_DBusCommandRuleLayers(t *testing.T) {
	dir := t.TempDir()
	writeWSConfig(t, dir, `overwrite:
  dbus:
    session:
      talk: [org.freedesktop.portal.FileChooser]
commands:
  - match: "uv run **"
    append:
      dbus:
        session:
          talk: [org.freedesktop.portal.Desktop]
`)
	ws, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // twice: the first run must not leak into the second
		cfg := &policy.Config{}
		ws.Apply(cfg)
		if rule, _ := ws.MatchRule("uv", []string{"run", "x"}); rule != nil {
			rule.Overrides().Apply(cfg)
		} else {
			t.Fatal("rule did not match")
		}
		if got, want := cfg.DBus.Session.Talk, []string{"org.freedesktop.portal.FileChooser", "org.freedesktop.portal.Desktop"}; !reflect.DeepEqual(got, want) {
			t.Errorf("run %d: session.talk = %v, want %v", i, got, want)
		}
	}
	if got := ws.Overwrite.DBus.Session.Talk; len(got) != 1 {
		t.Errorf("workspace config mutated: %v", got)
	}
}

func TestLoadConfig_DBusErrors(t *testing.T) {
	for name, body := range map[string]string{
		"both sections":       "append:\n  dbus:\n    session: {}\noverwrite:\n  dbus: {}\n",
		"both in a rule":      "commands:\n  - match: \"uv **\"\n    append:\n      dbus: {}\n    overwrite:\n      dbus: {}\n",
		"unknown bus":         "append:\n  dbus:\n    user: {}\n",
		"unknown filter list": "append:\n  dbus:\n    session:\n      own: [org.example]\n",
	} {
		dir := t.TempDir()
		writeWSConfig(t, dir, body)
		_, err := LoadConfig(dir)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.HasPrefix(name, "both") && !strings.Contains(err.Error(), "dbus appears in both") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
