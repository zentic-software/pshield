// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package udprelay

import "testing"

func TestHelloRoundTrip(t *testing.T) {
	tool, token, err := ParseHello(Hello("probe", "tok-1"))
	if err != nil || tool != "probe" || token != "tok-1" {
		t.Errorf("got %q %q %v", tool, token, err)
	}
}

func TestParseHello_Rejects(t *testing.T) {
	for _, b := range []string{"", "probe", "probe\n", "\ntok", "probe\ntok\nextra"} {
		if _, _, err := ParseHello([]byte(b)); err == nil {
			t.Errorf("ParseHello(%q) accepted", b)
		}
	}
}
