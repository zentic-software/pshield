// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package launcher

import (
	"reflect"
	"strings"
	"testing"
)

func TestMain_VersionPrintsVendorDir(t *testing.T) {
	out := captureStdout(t, func() {
		if code := Main([]string{"version"}, Defaults{ShareDir: "/usr/share/pshield"}); code != 0 {
			t.Errorf("exit code = %d, want 0", code)
		}
	})
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "pshield ") || lines[1] != "vendor profiles: /usr/share/pshield" {
		t.Errorf("output = %q, want the version line and then \"vendor profiles: /usr/share/pshield\"", out)
	}
}

func TestParseOwnFlags(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		wantQuiet bool
		wantRest  []string
	}{
		{
			name:     "bare positional",
			args:     []string{"npm", "install", "lodash"},
			wantRest: []string{"npm", "install", "lodash"},
		},
		{
			name:      "quiet then positional",
			args:      []string{"--quiet", "npm", "install"},
			wantQuiet: true,
			wantRest:  []string{"npm", "install"},
		},
		{
			name:      "single-dash quiet",
			args:      []string{"-quiet", "pip"},
			wantQuiet: true,
			wantRest:  []string{"pip"},
		},
		{
			name:      "equals form",
			args:      []string{"--quiet=true", "pip"},
			wantQuiet: true,
			wantRest:  []string{"pip"},
		},
		{
			name:     "tool flag after positional passes through",
			args:     []string{"npm", "--quiet", "install"},
			wantRest: []string{"npm", "--quiet", "install"},
		},
		{
			name:     "unrecognised flag ends parsing",
			args:     []string{"-r", "requirements.txt"},
			wantRest: []string{"-r", "requirements.txt"},
		},
		{
			name:     "old test flag is unrecognised in launcher",
			args:     []string{"--config-dir", "/tmp/cfg", "npm"},
			wantRest: []string{"--config-dir", "/tmp/cfg", "npm"},
		},
		{
			name: "no args",
			args: []string{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			quiet, rest := parseOwnFlags(tc.args)
			if quiet != tc.wantQuiet {
				t.Errorf("quiet = %v, want %v", quiet, tc.wantQuiet)
			}
			if !reflect.DeepEqual(rest, tc.wantRest) {
				t.Errorf("rest = %v, want %v", rest, tc.wantRest)
			}
		})
	}
}
