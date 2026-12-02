# pshield

pshield runs developer tools (npm, pip, an AI agent, an IDE) in a default-deny sandbox on Linux. Each tool gets one YAML
profile that lists the hosts, paths, and environment variables it may use. Everything else does not exist for it. The
chain is `pshield → bwrap → pshield-bridge → unix socket → pshield-service`.

## Build and test

```bash
make build              # three binaries + libpshield-trace{,-musl}.so into build/<arch>/ (ARCH=arm64 to cross)
make test               # unit tests only (./cmd/... ./internal/...) with -race
make test-integration   # full chain through real bwrap; needs bwrap, xdg-dbus-proxy, dbus-daemon, dbus-send, gcc
make lint               # golangci-lint, prettier --check on Markdown and MDX, the site copy rule, shellcheck, actionlint
make fmt                # gofmt + goimports, plus prettier --write on Markdown and MDX
make dist               # .deb and tarball per arch (amd64, arm64, riscv64) into dist/
```

- Run `make test` before committing. All tests must pass with `-race`.
- Run `make test-integration` for changes to the launcher, sandbox, proxy, port forwarding, or D-Bus paths. It starts
  its own sandboxes, so it stops at once inside pshield: run `command make test-integration` outside one.
- Unit tests must not need `bwrap`, a SOCKS proxy, or any external process.
- `make install`, `make uninstall`, and the alias targets also refuse to run sandboxed, and say what to run instead.

## Config options: read the references, keep them in sync

Never guess a config option or copy its syntax from memory. These four files list every option, and they are the source
of truth for what exists and how it is written:

| Config                             | Reference                                     |
| ---------------------------------- | --------------------------------------------- |
| Tool profile (`<tool>.yaml`)       | `config/reference/profile.yaml`               |
| Proxy tool (`proxy/<name>.yaml`)   | `config/reference/proxy-tool.yaml`            |
| Workspace (`.pshield/config.yaml`) | The commented block in `.pshield/config.yaml` |
| Site (`/etc/pshield/config.yaml`)  | `config/config.yaml`                          |

**Any change to a config option updates its reference in the same commit**: a new, renamed, or removed key, and also a
changed default, validation rule, or meaning. Update `www/content/docs/reference/` too. `TestReference_*`
(`internal/workspace/reference_test.go`) compares each file with the structs and fails on an undocumented or unknown
key. It cannot read comments, so keeping the prose true is on you.

`config/reference/` is deliberately not installed: `VENDOR_YAML` and `TOOLS` match `config/*.yaml` only, and no profile
belongs in that directory. `.pshield/` is read-only inside a sandbox, so its reference can only be edited from outside
one; a run inside a sandbox should prepare a patch instead.

## Repository layout

```
cmd/
  pshield/          # Generic wrapper; dispatches by `run` subcommand
  pshield-bridge/   # Runs inside bwrap; TCP→unix relay with header injection
  pshield-service/  # systemd --user service; enforces policy, logs decisions

internal/
  bridge/           # Header injection, CONNECT parsing, SOCKS5/plain-HTTP→CONNECT glue, UDP client
  dbus/             # xdg-dbus-proxy launcher for D-Bus filtering + blocked request logging
  debuglog/         # Log ingestion socket: real-time trace and D-Bus log streaming to pshield-service
  launcher/         # The pshield command: runSandbox, supervise, aliases, hooks
  policy/           # YAML policy loading and evaluation (no merging, no deny lists)
  portfwd/          # PORT-header relay protocol shared by both loopback bridges
  proxy/            # Token validation, CheckNet, ForbiddenIP/GuardedDial, tunnelling, UDP relay
  pwd/              # Edits the pwd:, workspaces:, and hooks_approved: parts of config.yaml
  sandbox/          # BuildBwrapArgs, tokens and leases, mount checks, protected directories
  socks5/           # SOCKS5 client (upstream) and server side (bridge)
  udprelay/         # udp.sock protocol
  workspace/        # Registered workspaces: .pshield/ config, commands:, hooks

lib/pshield-trace.c # LD_PRELOAD library for debug tracing (getenv, open, exec, spawn, mkdir → fd 3)
config/             # Vendor profiles (→ <prefix>/share/pshield/), config.yaml (→ /etc/pshield/), proxy/, reference/
apparmor/           # pshield-service AppArmor profile (a template the Makefile fills with the install paths)
systemd/            # pshield-service.service unit (a template, likewise)
packaging/          # .deb inputs, the tarball's install.sh, copyright
tests/integration/  # The full chain through real bwrap, plus the probe binary that acts as the sandboxed tool
www/                # The website and docs (proprietary, see Licensing)
```

## Rules that must hold

**Project**

- **No root.** Every component runs as the developer's user. No setuid, no privileged daemons.
- **Minimal dependencies.** Only `gopkg.in/yaml.v3`. A new dependency needs a strong reason and an update to
  `packaging/copyright`.
- **One YAML file per tool.** Adding a sandboxed tool needs no code change.
- **No deny lists in policy.** The YAML says what is allowed. Everything else is absent by construction: an empty root
  filesystem, `--clearenv`, `--unshare-net`.
- **Profiles are self-contained.** `/etc/pshield/<name>.yaml` replaces the vendor file. `include:` is depth 1 and unions
  capability fields only.
- **Every config is strict.** An unknown key is a load error in profiles, proxy tools, workspace configs, and
  `config.yaml`. Most typos only lose access, but some fail open: `pwd: {dney: [...]}` would silently empty a deny list.
  The cost is accepted: a stray key in `config.yaml` stops every tool until it is fixed.

**Security boundaries**

- **The only network exit is a unix socket.** `net` and `pid` in `share:` are load errors in a profile. Only a
  registered workspace may set them.
- **The token is a secret.** It never appears on a command line, in a mount path, or in a log. Per-run paths and logs
  use `sandbox.RunID`.
- **A token is valid only while its launcher lives.** The lease is written before every other file of a run and removed
  last, so a token never exists without one.
- **Forbidden destinations are never dialled** (loopback, link-local, multicast, and so on), whatever the rules say.
  Direct dials go through `proxy.GuardedDial`.
- **pshield-service stays CONNECT-only.** It never parses HTTP: that happens in the bridge, inside the sandbox.
- **A workspace config is honoured only if registered** in the root-owned `/etc/pshield/config.yaml`, so a tool cannot
  widen its own access by writing a file into its working directory.
- **Trust anchors stay read-only in every sandbox.** Each registered `<root>/.pshield` and the shim dir go in
  `opts.Protected`, and `BuildBwrapArgs` calls `protectMount` after every writable mount.
- **pshield's runtime dir is never mountable**, not even read-only (`sandbox.CheckMountRuntimeDir`).
- **Mount checks run on the path actually mounted**: expanded, globbed, and symlink-resolved.
- **A mount inside the project is never resolved through a symlink.** Any sandbox of the project can plant one, so a
  `{project_root}` path is opened from the root with `O_NOFOLLOW` and bound from that descriptor
  (`sandbox.OpenProjectPath`), or gets no mount of its own when a writable mount already covers it.
- **Command hooks run unsandboxed**, so they need registration and approval, and run from a snapshot of the locked
  files.
- **Actions are hooks a sandboxed tool requests**, under the same gates. The launcher runs them, never pshield-service.
  The caller's environment crosses only with `pass_caller_env`, because `BASH_ENV` runs before a script's first line.

**Behaviour**

- **A run ends when the whole sandbox is gone**, not when `bwrap` exits (`internal/launcher/supervise.go`).
- **Build metadata comes from `-ldflags`**, derived from git. The tag is the source of truth, and the commit date keeps
  builds reproducible. Go builds are static (`CGO_ENABLED=0`, `-buildvcs=false`).
- **Install paths come from `-ldflags` too** (`internal/paths`), set from `PREFIX`: `/usr` for the `.deb`, `/usr/local`
  for the tarball and `make install`. The two layouts never mix on one machine, and each installer refuses the other.
- **`libpshield-trace.so` is built with `zig cc`** against `GLIBC_MIN`, with a separate musl build. Bump it only
  deliberately.
- **exe_var shims are symlinks** to the multi-call `pshield` binary, never generated files.

## Testing conventions

- Pure functions (header injection, hostname matching, bwrap arguments) live in `internal/` with direct unit tests.
- `proxy.Handler.Dial` is injectable: tests pass a stub. Use `net.Pipe()` for in-process connections.
- Token and config files go in `t.TempDir()`.
- Integration tests use `tests/integration/probe`, a multi-subcommand binary that exercises each boundary from inside
  the sandbox. Security boundaries get an adversarial `TestSec_*` test.

## Adding a tool

1. Write `<tool>.yaml` from `config/reference/profile.yaml`, with `network`, `filesystem`, and `environment`. pshield
   finds the binary on the caller's `PATH` at launch and mounts it read-only, so no path is hardcoded.
2. Vendor profiles go in `config/`, with the `# SPDX-License-Identifier: CC0-1.0` header.
3. Add shell integration with `pshield aliases install`. Choose `install.method` by what the tool is: `alias` for a pure
   binary, `exe_var` for a shell function backed by a binary whose code never resets the variable, and `function` for a
   shell function pshield wraps (`config/conda.yaml`), plus `entrypoint` if there is no binary (`config/nvm.yaml`).
4. The profile is read from disk at each launch, so the service needs no reload. A running sandbox keeps the
   `network.allow` it started with.

GUI apps need display sockets, device nodes, `share: [ipc]`, and filtered D-Bus: see
`www/content/docs/guides/gui-apps.mdx` and `www/content/docs/guides/shell-tools.mdx`.

## Logs

All logs go to the systemd journal through pshield-service. The format is in `www/content/docs/reference/logging.mdx`.

```bash
journalctl --user -u pshield-service -f
journalctl --user -u pshield-service -o cat | grep -E '^DBUS_LOG .* verdict=(denied|hidden) '
```

Set `PSHIELD_DEBUG=1` to trace a tool's libc calls into the same log.

## Licensing

- pshield is MPL-2.0. Every new source file starts with these lines (after a shebang), using `#` for shell and a `/* */`
  block for CSS: `// SPDX-FileCopyrightText: 2026 Zentic Software Inc.` and `// SPDX-License-Identifier: MPL-2.0`. An
  outside contributor names themselves instead, as `CONTRIBUTING.md` describes.
- Vendor profiles in `config/` are CC0-1.0, because users copy them into `/etc/pshield`.
- `www/` is proprietary (`LicenseRef-Zentic-Proprietary`), except code examples in the docs, which are CC0-1.0. Do not
  copy code between `www/` and the pshield tree.
- Never copy GPL, LGPL, or AGPL code into the tree. Permissive code is fine with its notices in `packaging/copyright`.
- Outside contributions need the CLA: see `CONTRIBUTING.md`.

## Website

Site copy follows `www/STYLE.md`. **No semicolons and no em dashes** anywhere in the site copy: docs prose, headings,
table cells, callouts, frontmatter, and the user-visible strings in `www/app/` and `www/components/`. Rewrite the
sentence rather than swapping the character for a hyphen. En dashes are out too, so write ranges as `1024-65535`. Code
blocks, inline code, and source comments are exempt. `make lint` checks this in the MDX (`www/scripts/check-copy.mjs`),
not in `www/app/` or `www/components/`.

Never reformat `CLA.md` or `www/content/legal/`: `.prettierignore` says why.

## Out of scope

- Windows (not planned) and, for now, macOS (the design depends on Linux user namespaces and bubblewrap). An alternate
  macOS backend is under development, and the docs say so wherever they mention platform support
- Kernel exploit escape (pshield operates above the kernel trust boundary)
- Compromised allowlisted registries (use lockfiles and dependency scanning)
