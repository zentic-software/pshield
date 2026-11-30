// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package version holds build metadata stamped into the pshield binaries at
// link time via -ldflags "-X". All three binaries (pshield, pshield-bridge,
// pshield-service) import it so they report a consistent version.
//
// The Makefile derives the values from git:
//
//	-X github.com/zentic-software/pshield/internal/version.Version=$(VERSION)
//	-X github.com/zentic-software/pshield/internal/version.Commit=$(COMMIT)
//	-X github.com/zentic-software/pshield/internal/version.Date=$(DATE)
//
// A plain `go build` (no ldflags) leaves the defaults below, so a
// developer build self-identifies as "dev".
package version

// Build metadata, overridden at link time. Do not assign elsewhere.
var (
	// Version is the release version, normally a `git describe --tags` value
	// such as "v1.0.0" or "v1.0.0-3-gabc1234-dirty".
	Version = "dev"
	// Commit is the short git commit SHA the binary was built from.
	Commit = "none"
	// Date is the commit date (RFC3339), used instead of wall-clock build
	// time so builds are reproducible.
	Date = "unknown"
)

// String returns a single-line human-readable version summary, e.g.
// "v1.0.0 (commit abc1234, built 2026-06-14T12:00:00Z)".
func String() string {
	return Version + " (commit " + Commit + ", built " + Date + ")"
}
