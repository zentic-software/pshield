// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package pattern

import (
	"bytes"
	"io"
	"testing"
)

func TestDeterministicAndChunkIndependent(t *testing.T) {
	a, _ := io.ReadAll(New(42, 10000))
	var b bytes.Buffer
	r := New(42, 10000)
	chunk := make([]byte, 7)
	for {
		n, err := r.Read(chunk)
		b.Write(chunk[:n])
		if err != nil {
			break
		}
	}
	if len(a) != 10000 || !bytes.Equal(a, b.Bytes()) {
		t.Fatal("stream depends on read sizes")
	}
	c, _ := io.ReadAll(New(43, 10000))
	if bytes.Equal(a, c) {
		t.Error("different seeds gave the same stream")
	}
}
