// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

// Package paths holds the install locations the binaries were built for. The
// Makefile sets BinDir and ShareDir at link time (-ldflags -X) from PREFIX:
// /usr for the .deb, /usr/local for the tarball and `make install`. A plain
// `go build` gets the /usr/local defaults.
package paths

var (
	// BinDir holds pshield, pshield-bridge, and pshield-service.
	BinDir = "/usr/local/bin"
	// ShareDir holds the vendor profiles, proxy/, and libpshield-trace.so.
	ShareDir = "/usr/local/share/pshield"
)

// ConfigDir holds config.yaml and the site's own profiles. It is the same for
// every install.
const ConfigDir = "/etc/pshield"
