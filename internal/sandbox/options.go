// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

package sandbox

import (
	"path/filepath"

	"github.com/zentic-software/pshield/internal/paths"
)

const defaultProxyPort = "3128"

// Options holds runtime values needed to build the sandbox invocation.
type Options struct {
	// ToolName is used for --tool passed to pshield-bridge.
	ToolName string
	// ToolPath is where the tool was found on the host PATH, before its
	// symlinks are resolved. The tool runs through it when it reaches the
	// mounted binary inside the sandbox, so a multi-call binary sees the
	// name it was called by in argv[0] (see toolPathLinks).
	ToolPath string
	// TokenFD is the descriptor, inherited through bwrap, from which
	// pshield-bridge reads the run's token (--token-fd). The token never goes
	// on a command line: /proc/<pid>/cmdline is readable by every process
	// that can see the PID, with no ptrace check.
	TokenFD int
	// ProxySockHost is the path to proxy.sock on the host filesystem.
	ProxySockHost string
	// ProxySockSandbox is the path proxy.sock is bind-mounted to inside the sandbox.
	ProxySockSandbox string
	// UDPSockHost is the path to pshield-service's udp.sock on the host. When
	// non-empty (the launcher clears it if the service does not provide the
	// socket) it is bind-mounted at UDPSockSandbox and passed to
	// pshield-bridge as --udp-socket, enabling SOCKS5 UDP ASSOCIATE.
	UDPSockHost    string
	UDPSockSandbox string
	// ContentFiles are rendered content mounts (see RenderContentMounts),
	// ro-bound after every other policy mount so they overlay a file inside
	// an ro-bound directory (e.g. /etc/ssh/ssh_config under ro: [/etc]).
	ContentFiles []ContentFile
	// BridgeBinary is the path to pshield-bridge inside the sandbox (host path).
	BridgeBinary string
	// ProxyPort is the TCP port pshield-bridge listens on inside the sandbox.
	ProxyPort string
	// RWAppend is appended to the tool policy's filesystem.rw list (from config.yaml).
	RWAppend []string
	// ROAppend is appended to the tool policy's filesystem.ro list (from config.yaml).
	ROAppend []string
	// Protected lists host directories that must stay read-only and in
	// place wherever a writable mount exposes them: every registered
	// workspace's <root>/.pshield and the exe_var shim dir. See protectMount.
	Protected []Protected
	// DBusSessionSocket is the path to a filtered D-Bus session bus socket
	// created by xdg-dbus-proxy. When non-empty, it is bind-mounted into
	// the sandbox at $XDG_RUNTIME_DIR/bus.
	DBusSessionSocket string
	// DBusSystemSocket is the path to a filtered D-Bus system bus socket.
	// When non-empty, it is bind-mounted at /var/run/dbus/system_bus_socket.
	DBusSystemSocket string
	// SandboxToHostDirOnHost is the host-side directory holding the unix
	// socket that bridges forward_sandbox_to_host ports. When non-empty,
	// it is bind-mounted into the sandbox at SandboxToHostDirInSandbox so
	// pshield-bridge can accept inbound connections from pshield-service.
	SandboxToHostDirOnHost string
	// SandboxToHostDirInSandbox is the in-sandbox bind-mount point for the
	// forward_sandbox_to_host socket directory
	// (default: /run/pshield/sandbox_to_host).
	SandboxToHostDirInSandbox string
	// HostToSandboxDirOnHost is the host-side directory holding the unix
	// socket that bridges forward_host_to_sandbox ports. When non-empty,
	// it is bind-mounted into the sandbox at HostToSandboxDirInSandbox so
	// pshield-bridge can dial pshield-service for outbound host-port access.
	HostToSandboxDirOnHost string
	// HostToSandboxDirInSandbox is the in-sandbox bind-mount point for the
	// forward_host_to_sandbox socket directory
	// (default: /run/pshield/host_to_sandbox).
	HostToSandboxDirInSandbox string
	// HostToSandboxPorts lists the TCP ports that pshield-bridge listens on
	// at the sandbox's 127.0.0.1 — the values from forward_host_to_sandbox
	// in the tool YAML. Each accepted connection is relayed to
	// pshield-service, which dials the matching port on the host.
	HostToSandboxPorts []int
	// ActionsDirOnHost is the host-side directory holding the socket of the
	// run's granted actions. When non-empty it is ro-bound at
	// ActionsDirInSandbox; connecting to a socket needs no writable mount.
	ActionsDirOnHost    string
	ActionsDirInSandbox string
	// EnvOverwrites holds evaluated environment.overwrite key-value pairs.
	// These are set via --setenv after the allow pass-through, overriding
	// any host value for the same variable name.
	EnvOverwrites map[string]string
	// TraceLibrary is the host path to libpshield-trace.so. When non-empty,
	// it is ro-bind-mounted into the sandbox and LD_PRELOAD is set so all
	// child processes are traced. Trace output goes to fd 3.
	TraceLibrary string
	// PasswdFile and GroupFile are host paths to synthetic single-user
	// /etc/passwd and /etc/group files (see WriteIdentityFiles). When
	// non-empty each is ro-bound at /etc/passwd / /etc/group, unless the tool
	// already provides a real one. Fixes getpwuid(uid) for tools like
	// ssh-keygen, git, and gpg that run with the host uid but no passwd file.
	PasswdFile string
	GroupFile  string
	// Debug, when true, sets PSHIELD_DEBUG=1 in the sandbox so pshield-bridge
	// emits its port-forward diagnostics. Off by default.
	Debug bool
}

// DefaultOptions returns Options populated with production defaults.
func DefaultOptions(toolName string, runtimeDir string) Options {
	return Options{
		ToolName:         toolName,
		ProxySockHost:    filepath.Join(runtimeDir, "pshield", "proxy.sock"),
		ProxySockSandbox: "/run/pshield/proxy.sock",
		UDPSockHost:      filepath.Join(runtimeDir, "pshield", "udp.sock"),
		UDPSockSandbox:   "/run/pshield/udp.sock",
		BridgeBinary:     filepath.Join(paths.BinDir, "pshield-bridge"),
		ProxyPort:        defaultProxyPort,
	}
}
