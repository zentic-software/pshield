// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseStat(t *testing.T) {
	// The command name may hold spaces and parentheses; fields count after
	// its last ")". Field 22 (start time) is 9876.
	rest := " S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 9876 20 21"
	for _, comm := range []string{"(bash)", "(a b) c))", "()"} {
		state, start, err := parseStat("4242 " + comm + rest)
		if err != nil || state != "S" || start != 9876 {
			t.Errorf("parseStat with comm %q = %q %d %v", comm, state, start, err)
		}
	}
	if _, _, err := parseStat("4242 (short) S 1 2"); err == nil {
		t.Error("truncated stat accepted")
	}
	if _, _, err := parseStat("no parenthesis"); err == nil {
		t.Error("stat without a command accepted")
	}
}

func TestProcID_Alive(t *testing.T) {
	self, err := SelfProcID()
	if err != nil || self.PID != os.Getpid() || self.Start == 0 {
		t.Fatalf("SelfProcID = %+v, %v", self, err)
	}
	if !self.Alive() {
		t.Error("own process not alive")
	}
	// A recycled PID has another start time.
	if (ProcID{PID: self.PID, Start: self.Start + 1}).Alive() {
		t.Error("wrong start time counted as alive")
	}
	if (ProcID{}).Alive() || (ProcID{PID: -1}).Alive() {
		t.Error("zero ProcID counted as alive")
	}
}

func TestDescendants(t *testing.T) {
	tree := map[int][]int{1: {2, 3}, 2: {4}, 3: {5, 6}, 6: {1}} // a stale cycle must not loop
	got := Descendants(1, func(p int) []int { return tree[p] })
	if want := []int{2, 3, 4, 5, 6}; !reflect.DeepEqual(got, want) {
		t.Errorf("Descendants = %v, want %v", got, want)
	}
	if got := ParsePIDs("12 34 \nx -1 0"); !reflect.DeepEqual(got, []int{12, 34}) {
		t.Errorf("ParsePIDs = %v", got)
	}
}

func TestLease(t *testing.T) {
	dir := t.TempDir()
	self, _ := SelfProcID()
	if err := WriteLease(dir, "tok", Lease{Launcher: self}); err != nil {
		t.Fatal(err)
	}
	if !LeaseHeld(dir, "tok") {
		t.Error("lease of a live launcher not held")
	}
	// Recording the sandbox replaces the file atomically; no temporary file
	// (which the service's sweep skips by its leading dot) is left behind.
	l := Lease{Launcher: self, Bwrap: ProcID{PID: 66, Start: 67}, Sandbox: ProcID{PID: 77, Start: 88},
		Adopted: []ProcID{{PID: 90, Start: 91}, {PID: 92, Start: 93}}}
	if err := WriteLease(dir, "tok", l); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLease(dir, "tok")
	if err != nil || !reflect.DeepEqual(got, l) {
		t.Errorf("ReadLease = %+v, %v; want %+v", got, err, l)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "tok"+LeaseExt {
		t.Errorf("token dir holds %v", entries)
	}

	if err := WriteLease(dir, "dead", Lease{Launcher: ProcID{PID: self.PID, Start: self.Start + 1}}); err != nil {
		t.Fatal(err)
	}
	if LeaseHeld(dir, "dead") || LeaseHeld(dir, "missing") {
		t.Error("lease of a dead or missing launcher counted as held")
	}
	os.WriteFile(filepath.Join(dir, "bad"+LeaseExt), []byte("launcher x y\n"), 0o600) //nolint:errcheck
	if _, err := ReadLease(dir, "bad"); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("malformed lease: %v", err)
	}
	RemoveLease(dir, "tok")
	if _, err := ReadLease(dir, "tok"); err == nil {
		t.Error("lease still there after RemoveLease")
	}
}
