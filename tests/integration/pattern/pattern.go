// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package pattern produces a deterministic pseudo-random byte stream, so the
// integration test (on the host) and the probe (in the sandbox) can generate
// the same large payload independently and compare SHA-256 digests instead
// of shipping the data around. Test-only; never imported by pshield itself.
package pattern

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// Reader yields n bytes of an xorshift64* stream seeded with seed, then EOF.
type Reader struct {
	state uint64
	left  int64
	buf   [8]byte
	off   int
}

// New returns a Reader for n bytes. The same seed always yields the same bytes.
func New(seed uint64, n int64) *Reader {
	if seed == 0 {
		seed = 0x9E3779B97F4A7C15
	}
	return &Reader{state: seed, left: n, off: 8}
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.left {
		p = p[:r.left]
	}
	for i := range p {
		if r.off == 8 {
			r.state ^= r.state >> 12
			r.state ^= r.state << 25
			r.state ^= r.state >> 27
			v := r.state * 0x2545F4914F6CDD1D
			for j := 0; j < 8; j++ {
				r.buf[j] = byte(v >> (8 * j))
			}
			r.off = 0
		}
		p[i] = r.buf[r.off]
		r.off++
	}
	r.left -= int64(len(p))
	return len(p), nil
}

// SHA256 returns the hex digest of the n-byte stream for seed.
func SHA256(seed uint64, n int64) string {
	h := sha256.New()
	io.Copy(h, New(seed, n)) //nolint:errcheck
	return hex.EncodeToString(h.Sum(nil))
}
