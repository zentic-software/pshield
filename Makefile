# SPDX-FileCopyrightText: 2026 Zentic Software Inc.
# SPDX-License-Identifier: MPL-2.0

BINARIES    := pshield-bridge pshield-service pshield
GO          := go
ZIG         ?= zig
INSTALL     := install

# Target architecture, in Debian naming — which matches GOARCH for every arch
# we ship, so it is passed to `go build` unchanged. Defaults to the host. Build
# another with `make build ARCH=arm64`; `make dist` builds all of $(ARCHES).
ARCHES      := amd64 arm64 riscv64
HOST_ARCH   := $(patsubst x86_64,amd64,$(patsubst aarch64,arm64,$(shell uname -m)))
ARCH        ?= $(HOST_ARCH)
ZIG_ARCH_amd64   := x86_64
ZIG_ARCH_arm64   := aarch64
ZIG_ARCH_riscv64 := riscv64
ZIG_ARCH    := $(ZIG_ARCH_$(ARCH))
# Checked when a build recipe runs (not at parse time), so unrelated targets
# still work on hosts we don't build for.
check-arch   = $(if $(ZIG_ARCH),,$(error unsupported ARCH=$(ARCH); supported: $(ARCHES)))

# Install prefix: /usr/local for `make install` and the tarball. The .deb is
# built for /usr (package-deb sets it), because a Debian package never installs
# into /usr/local. The binaries are stamped with their install paths
# (internal/paths), so each prefix gets its own build dir, and BIN_DIR and
# SHARE_DIR follow PREFIX: set PREFIX, not them. systemd finds user units in
# /usr/lib/systemd/user and /usr/local/lib/systemd/user only, so any other
# prefix also needs UNIT_DIR=/etc/systemd/user.
PREFIX      ?= /usr/local
DEB_PREFIX  := /usr
BUILD_ROOT  := build
BUILD_DIR   ?= $(BUILD_ROOT)/$(ARCH)$(if $(filter-out /usr/local,$(PREFIX)),$(subst /,-,$(PREFIX)))
BIN_DIR     := $(PREFIX)/bin
SHARE_DIR   := $(PREFIX)/share/pshield
UNIT_DIR    ?= $(PREFIX)/lib/systemd/user
CONFIG_DIR  ?= /etc/pshield
APPARMOR_DIR ?= /etc/apparmor.d

# Build metadata stamped into the binaries via -ldflags -X. Derived from git
# automatically (overridable; the release workflow passes VERSION=<tag>):
#   - exact tag           -> v1.0.0, or v1.0.0-rc.1 for a release candidate
#   - commits past a tag  -> v1.0.0-3-gabc1234  (last tag + commits-ahead + hash)
#   - dirty working tree  -> ...-dirty
#   - no tags yet         -> dev-abc1234
#   - not a git checkout  -> dev
# No commit hash is stamped apart from the one in VERSION: a release is its tag, and a public rebuild of the tag from
# the mirror, whose commits have other hashes, gives the same bytes.
COMMIT      := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
# The commit time, not wall-clock time, so builds are reproducible: the binaries' DATE, the tarball's file times, and
# dpkg-deb, which reads it from the environment. GitHub's release build passes the official build's value, which the
# public tag carries (.github/workflows/release.yml).
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
export SOURCE_DATE_EPOCH
DATE        ?= $(if $(filter 0,$(SOURCE_DATE_EPOCH)),unknown,$(shell date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ))
GIT_DESCRIBE := $(shell git describe --tags --dirty 2>/dev/null)
VERSION     ?= $(if $(GIT_DESCRIBE),$(GIT_DESCRIBE),$(if $(filter-out none,$(COMMIT)),dev-$(COMMIT),dev))
VERSION_PKG := github.com/zentic-software/pshield/internal/version
PATHS_PKG   := github.com/zentic-software/pshield/internal/paths
GO_LDFLAGS  := -X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).Date=$(DATE) \
	-X $(PATHS_PKG).BinDir=$(BIN_DIR) -X $(PATHS_PKG).ShareDir=$(SHARE_DIR)

# Fills the install paths into the .in templates: the systemd unit, the
# AppArmor profile, and the tarball's install.sh.
RENDER      = sed -e 's,@BIN_DIR@,$(BIN_DIR),g' -e 's,@SHARE_DIR@,$(SHARE_DIR),g' -e 's,@UNIT_DIR@,$(UNIT_DIR),g'
# Pure-Go static binaries (no cgo): portable across glibc/musl hosts and
# cross-compiled by the Go toolchain alone. -buildvcs=false: the version comes
# from GO_LDFLAGS, and Go's own VCS stamp would be wrong or fail in some
# checkouts (a git worktree or submodule whose .git is a file). -trimpath: source paths are recorded relative to
# their module, so where the checkout lives does not change the bytes.
GO_BUILD    := CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -buildvcs=false -trimpath -ldflags '$(GO_LDFLAGS)'

# libpshield-trace.so is the only C artifact. It is LD_PRELOADed into the
# sandboxed tool, so it must match the tool's libc: one build per libc per
# arch. `zig cc` (clang plus bundled glibc/musl headers and stubs) cross-builds
# all of them from one host and links against exactly GLIBC_MIN's symbol set,
# so the glibc build loads on any host with that glibc or newer — independent
# of the build host's glibc. Bump GLIBC_MIN only deliberately.
GLIBC_MIN   ?= 2.28
# -g0: zig cc emits debug info by default, and it records the build directory and zig's own install path, so every
# checkout gave other bytes.
TRACE_CFLAGS := -shared -fPIC -Wall -Wextra -O2 -g0
TRACE_LIBS  := $(BUILD_DIR)/libpshield-trace.so $(BUILD_DIR)/libpshield-trace-musl.so
check-zig    = command -v $(ZIG) >/dev/null 2>&1 || { \
	echo "build: '$(ZIG)' not found; it builds libpshield-trace.so for every arch/libc." >&2; \
	echo "       Install Zig (the release builds use 0.17.0) from" >&2; \
	echo "       https://ziglang.org/download/ and put it on PATH, or pass ZIG=/path/to/zig." >&2; \
	exit 1; }

# Which trace library `make install` puts on this host: musl only when the
# host is musl-based (no GNU libc, and a musl loader present).
HOST_LIBC   := $(shell if getconf GNU_LIBC_VERSION >/dev/null 2>&1 || ! ls /lib/ld-musl-*.so.1 >/dev/null 2>&1; then echo gnu; else echo musl; fi)
HOST_TRACE_LIB := $(BUILD_DIR)/libpshield-trace$(if $(filter musl,$(HOST_LIBC)),-musl).so

# Release packaging.
DIST_DIR    ?= dist
DIST_ARCHES ?= $(ARCHES)
# The .deb version drops the v and writes a pre-release's - as ~ (1.0.0-rc.1 -> 1.0.0~rc.1): dpkg reads a - as the
# start of a Debian revision and sorts 1.0.0-rc.1 after 1.0.0, so apt would never upgrade an RC to its release. A
# version that does not start with a digit (dev-abc1234, with no tag to describe) becomes 0.0.0~dev.abc1234, because
# dpkg refuses it as it is, and the ~ sorts it below every release.
PKG_VERSION := $(shell printf '%s' '$(VERSION)' | sed -E 's/^v//; s/^([0-9]+\.[0-9]+\.[0-9]+)-([A-Za-z])/\1~\2/; /^[0-9]/!{s/-/./g; s/^/0.0.0~/;}')
# The .deb Maintainer field. Release builds pass the real one (the DEB_MAINTAINER Actions secret); this default only
# marks a package built somewhere else.
MAINTAINER  ?= pshield local build <root@localhost>
TARBALL     := pshield-$(VERSION)-linux-$(ARCH).tar.gz
DEB         := pshield_$(PKG_VERSION)_$(ARCH).deb
VENDOR_YAML := $(filter-out config/config.yaml,$(wildcard config/*.yaml))
# Proxy tools (enabled by proxy_tools: [...]) install to <share>/proxy/.
PROXY_YAML  := $(wildcard config/proxy/*.yaml)

# When invoked via sudo, use the original user's home rather than root's.
REAL_USER   := $(or $(SUDO_USER),$(USER))
REAL_HOME   := $(shell getent passwd $(REAL_USER) | cut -d: -f6)
BASHRC      ?= $(REAL_HOME)/.bashrc
# Per-user dir for exe_var shim symlinks (pshield-<tool> -> $(BIN_DIR)/pshield).
# Resolved to the invoking user's home so `make install` under sudo creates them
# for that user, not root. Mirrors the launcher's userShimDir default.
SHIM_DIR    ?= $(REAL_HOME)/.local/share/pshield/bin

# Tools to alias in ~/.bashrc. Override with: make install TOOLS="npm pip"
TOOLS       ?= $(sort $(basename $(notdir $(filter-out config/config.yaml config/config.yml,$(wildcard config/*.yaml config/*.yml)))))

# Markdown tools settings
PRETTIER := prettier
# Git lists the files, tracked or not, so every .gitignore applies (prettier reads only the top-level one). Prettier
# still skips .prettierignore entries. Without git, prettier expands the globs itself.
MD_GLOBS  := $(or $(shell git ls-files --cached --others --exclude-standard '*.md' '*.mdx' 2>/dev/null),'**/*.md' '**/*.mdx')
MDX_FILES := $(wildcard www/content/*/*.mdx www/content/*/*/*.mdx)
# Shell scripts for shellcheck (errors and warnings; style notes are not enforced), and the workflows for actionlint,
# which also shellchecks every run: block. Gitea's workflows need .gitea/actionlint.yaml for that dialect.
SH_FILES  := $(or $(shell git ls-files --cached --others --exclude-standard '*.sh' '*.sh.in' 'packaging/deb/p*' 2>/dev/null),$(wildcard *.sh */*.sh */*/*.sh packaging/*.sh.in packaging/deb/p*))
GITEA_WORKFLOWS := $(wildcard .gitea/workflows/*.yml)

# Documentation / marketing site (www/). Next.js + @next/mdx + Mantine, built as
# a static export that any static file host can serve.
WWW_DIR     ?= www
WWW_PORT    ?= 4000
# 127.0.0.1, not localhost: the address pshield's port forward dials inside the
# sandbox and listens on the host, and it never resolves to ::1.
WWW_HOST    ?= 127.0.0.1
NPM         ?= npm

.PHONY: all build test test-verbose test-integration lint fmt clean install uninstall install-aliases uninstall-aliases fix-aliases enable disable version dist rebuild package-tarball package-deb \
	www-check-node www-install www-ci www-preview www-build www-serve www-typecheck www-clean-cache www-clean

# Targets that cannot run inside a pshield sandbox. pshield sets PSHIELD=1 in
# every sandbox, so stop there before doing anything and say what to run
# instead:
#   - install, uninstall write system directories as root. `sudo make install`
#     never runs sandboxed (the make alias does not expand after sudo), and
#     sudo resets the environment, so it passes this check.
#   - the aliases targets rewrite ~/.bashrc and the shim dir. A sandbox has no
#     ~/.bashrc and a throwaway home, so they would write a copy that vanishes
#     with the sandbox and report success; the shim dir is read-only there.
#   - enable, disable drive the systemd user manager, which systemctl cannot
#     reach from a sandbox.
#   - test-integration starts its own sandboxes: where AppArmor confines bwrap
#     (Ubuntu's unpriv_bwrap denies capabilities in a nested user namespace)
#     nearly every test fails with bwrap's "No permissions to create a new
#     namespace", and the UDP tests skip, since a sandbox has no non-loopback
#     address.
ifeq ($(PSHIELD),1)
ROOT_GOALS    := $(filter install uninstall,$(MAKECMDGOALS))
ALIASES_GOALS := $(filter install-aliases fix-aliases uninstall-aliases,$(MAKECMDGOALS))
HOST_GOALS    := $(filter enable disable test-integration,$(MAKECMDGOALS))
ifneq ($(ROOT_GOALS),)
$(error make $(ROOT_GOALS) needs root and cannot run inside a pshield sandbox; run it outside: sudo make $(ROOT_GOALS))
endif
ifneq ($(ALIASES_GOALS),)
$(error make $(ALIASES_GOALS) writes ~/.bashrc, which a pshield sandbox cannot reach; run it outside: pshield aliases $(if $(filter uninstall-aliases,$(ALIASES_GOALS)),uninstall,install))
endif
ifneq ($(HOST_GOALS),)
$(error make $(HOST_GOALS) cannot run inside a pshield sandbox; run it outside: command make $(HOST_GOALS))
endif
endif

all: build

# Outputs go to build/<arch>/, so switching ARCH never reuses another arch's
# binaries (the Go targets have no prerequisites, by design: `sudo make
# install` must not re-invoke go as root).
build: $(addprefix $(BUILD_DIR)/,$(BINARIES)) $(TRACE_LIBS)

$(BUILD_DIR)/pshield-bridge:
	$(check-arch)
	mkdir -p $(BUILD_DIR)
	$(GO_BUILD) -o $@ ./cmd/pshield-bridge

$(BUILD_DIR)/pshield-service:
	$(check-arch)
	mkdir -p $(BUILD_DIR)
	$(GO_BUILD) -o $@ ./cmd/pshield-service

$(BUILD_DIR)/pshield:
	$(check-arch)
	mkdir -p $(BUILD_DIR)
	$(GO_BUILD) -o $@ ./cmd/pshield

$(BUILD_DIR)/libpshield-trace.so: lib/pshield-trace.c
	$(check-arch)
	@$(check-zig)
	mkdir -p $(BUILD_DIR)
	$(ZIG) cc -target $(ZIG_ARCH)-linux-gnu.$(GLIBC_MIN) $(TRACE_CFLAGS) -o $@ $<

$(BUILD_DIR)/libpshield-trace-musl.so: lib/pshield-trace.c
	$(check-arch)
	@$(check-zig)
	mkdir -p $(BUILD_DIR)
	$(ZIG) cc -target $(ZIG_ARCH)-linux-musl $(TRACE_CFLAGS) -o $@ $<

# Unit tests — no external processes (bwrap, dbus, etc.) required.
test:
	$(GO) test -race -count=1 ./cmd/... ./internal/...

test-verbose:
	$(GO) test -race -count=1 -v ./cmd/... ./internal/...

# Integration tests — run the full pshield → bwrap → bridge → service chain.
# Requires bwrap, xdg-dbus-proxy, dbus-daemon, dbus-send, gcc on PATH. Runs
# outside pshield (see the sandbox check above).
test-integration:
	$(GO) test -race -count=1 -timeout 240s ./tests/integration/...

lint:
	golangci-lint run ./...
	@$(PRETTIER) --check $(MD_GLOBS)
	@node www/scripts/check-copy.mjs $(MDX_FILES)
	shellcheck -S warning $(SH_FILES)
	actionlint .github/workflows/*.yml
	$(if $(GITEA_WORKFLOWS),actionlint -config-file .gitea/actionlint.yaml $(GITEA_WORKFLOWS))

fmt:
	$(GO) fmt ./...
	@$(PRETTIER) --write $(MD_GLOBS)

clean:
	rm -rf $(BUILD_ROOT) $(BUILD_DIR)

# install requires write access to system directories (typically via sudo).
# Files go under $(PREFIX), the unit to $(UNIT_DIR).
# Aliases are written to BASHRC as the invoking user.
install: build
	@case "$$(dpkg-query -W -f='$${Status}' pshield 2>/dev/null)" in \
	*" ok installed") \
		echo "make install: the pshield package is installed, and the two would shadow each other; remove it first (sudo apt purge pshield)" >&2; \
		exit 1 ;; \
	*" ok config-files") \
		echo "make install: the removed pshield package still owns /etc/apparmor.d/pshield-service, and dpkg would not restore it after make uninstall deletes it; purge the package first (sudo apt purge pshield)" >&2; \
		exit 1 ;; \
	esac
	$(INSTALL) -d $(BIN_DIR)
	$(INSTALL) -m 755 $(BUILD_DIR)/pshield-bridge $(BUILD_DIR)/pshield-service $(BUILD_DIR)/pshield \
		$(BIN_DIR)/

	$(INSTALL) -d $(SHARE_DIR)
	$(INSTALL) -m 644 $(filter-out config/config.yaml,$(wildcard config/*.yaml)) $(SHARE_DIR)/
	$(INSTALL) -d $(SHARE_DIR)/proxy
	$(INSTALL) -m 644 $(PROXY_YAML) $(SHARE_DIR)/proxy/
	$(INSTALL) -m 644 $(HOST_TRACE_LIB) $(SHARE_DIR)/libpshield-trace.so
	@echo "pshield: default profiles installed to $(SHARE_DIR)/"
	@echo "         to customise a tool, copy its profile to $(CONFIG_DIR)/:"
	@echo "           sudo cp $(SHARE_DIR)/npm.yaml $(CONFIG_DIR)/npm.yaml"

	$(INSTALL) -d $(CONFIG_DIR)
	@if [ ! -f $(CONFIG_DIR)/config.yaml ]; then \
		$(INSTALL) -m 644 config/config.yaml $(CONFIG_DIR)/; \
		echo "pshield: installed config.yaml to $(CONFIG_DIR)/"; \
		echo "         run: sudo pshield pwd allow  (from each project root you want to sandbox)"; \
	else \
		echo "pshield: $(CONFIG_DIR)/config.yaml already exists — skipping (edit to configure proxy/workspace settings)"; \
	fi

	$(INSTALL) -d $(UNIT_DIR)
	$(RENDER) systemd/pshield-service.service.in > $(UNIT_DIR)/pshield-service.service
	chmod 644 $(UNIT_DIR)/pshield-service.service

	# AppArmor profile — required for the --user service to run under
	# kernel.apparmor_restrict_unprivileged_userns=1 (Ubuntu 24.04+). Best-effort:
	# always laid down; loaded only where apparmor_parser exists (the unit's
	# `AppArmorProfile=-pshield-service` tolerates its absence otherwise).
	$(INSTALL) -d $(APPARMOR_DIR)
	$(RENDER) apparmor/pshield-service.in > $(APPARMOR_DIR)/pshield-service
	chmod 644 $(APPARMOR_DIR)/pshield-service
	@if command -v apparmor_parser >/dev/null 2>&1; then \
		apparmor_parser -r -W $(APPARMOR_DIR)/pshield-service \
			&& echo "pshield: loaded AppArmor profile $(APPARMOR_DIR)/pshield-service" \
			|| echo "pshield: WARNING could not load AppArmor profile (continuing)"; \
	else \
		echo "pshield: apparmor_parser not found — profile installed but not loaded"; \
	fi

	$(MAKE) install-aliases

# install-aliases writes shell hooks to ~/.bashrc for each tool by delegating to
# `pshield aliases install` (the single source of truth for managing the
# marker-delimited block). Each tool's YAML install.method controls what is
# written: alias (default) — alias TOOL="pshield run TOOL"; exe_var — creates a
# shim symlink $(SHIM_DIR)/pshield-TOOL -> $(BIN_DIR)/pshield and exports the
# tool's binary-path variable (e.g. CONDA_EXE) to point at it. Existing originals
# are NOT replaced — they remain accessible via their real paths and are only
# shadowed in interactive shells.
#
# The command is idempotent (it strips and rewrites any existing block), so
# re-running refreshes the hooks and picks up newly added tools. Passing
# $(TOOLS) honors `make install TOOLS="npm pip"`; --rc-file and --shim-dir are
# explicit so this works under sudo (where the command's default ~ would resolve
# to root's home), and the chowns restore ownership after a root-run rewrite.
install-aliases:
	@$(BIN_DIR)/pshield aliases install \
		--rc-file $(BASHRC) \
		--config-dir $(CONFIG_DIR) \
		--share-dir $(SHARE_DIR) \
		--bin-dir $(BIN_DIR) \
		--shim-dir $(SHIM_DIR) \
		$(TOOLS)
	@chown $(REAL_USER): $(BASHRC) 2>/dev/null || true
	@[ -d $(SHIM_DIR) ] && chown -R $(REAL_USER): $(REAL_HOME)/.local/share/pshield 2>/dev/null || true

# fix-aliases refreshes the managed block (moving it to the end of ~/.bashrc).
# install-aliases is already idempotent, so this is just an alias for it; kept
# for the documented muscle-memory of running it after `conda init` etc.
fix-aliases: install-aliases

# uninstall-aliases removes the pshield hook block from ~/.bashrc and deletes
# any exe_var shim symlinks created in $(SHIM_DIR).
uninstall-aliases:
	@$(BIN_DIR)/pshield aliases uninstall \
		--rc-file $(BASHRC) \
		--config-dir $(CONFIG_DIR) \
		--share-dir $(SHARE_DIR) \
		--bin-dir $(BIN_DIR) \
		--shim-dir $(SHIM_DIR) \
		$(TOOLS) || true
	@chown $(REAL_USER): $(BASHRC) 2>/dev/null || true

uninstall: uninstall-aliases
	rm -f $(BIN_DIR)/pshield-bridge $(BIN_DIR)/pshield-service $(BIN_DIR)/pshield
	rm -rf $(SHARE_DIR)
	rm -f $(UNIT_DIR)/pshield-service.service
	@if command -v apparmor_parser >/dev/null 2>&1 && [ -f $(APPARMOR_DIR)/pshield-service ]; then \
		apparmor_parser -R $(APPARMOR_DIR)/pshield-service 2>/dev/null || true; \
	fi
	rm -f $(APPARMOR_DIR)/pshield-service

enable:
	systemctl --user daemon-reload
	systemctl --user enable --now pshield-service
	systemctl --user restart pshield-service

disable:
	systemctl --user disable --now pshield-service

# version prints the build metadata that would be stamped into the binaries.
version:
	@echo "version=$(VERSION) date=$(DATE)"

# ---------------------------------------------------------------------------
# Release packaging
#
# `make dist` builds version-stamped binaries plus the trace libraries for
# every arch in $(DIST_ARCHES) (default: $(ARCHES)), producing per arch in
# $(DIST_DIR):
#   - pshield-<version>-linux-<arch>.tar.gz  (portable; ships install.sh and
#                                             both the glibc and musl trace .so)
#   - pshield_<version>_<arch>.deb           (apt install ./pshield_*.deb; glibc)
# and one SHA256SUMS covering all of them. Everything cross-builds from one
# host: Go natively, the trace .so via $(ZIG). Restrict with e.g.
# `make dist DIST_ARCHES=arm64`; package-tarball/package-deb build one ARCH.
#
# A release build calls `make dist VERSION=<tag>`. Each package rebuilds its
# Go binaries (`rebuild`), so they always carry the current VERSION.
# Only dpkg-deb (from dpkg-dev) is required for the .deb — no fpm/ruby.
# ---------------------------------------------------------------------------
DIST_FILES   = $(foreach a,$(DIST_ARCHES),pshield-$(VERSION)-linux-$(a).tar.gz pshield_$(PKG_VERSION)_$(a).deb)

# A package always gets freshly built binaries: the Go targets have no prerequisites, so binaries left in $(BUILD_DIR)
# by an earlier commit or VERSION would otherwise ship under this one's version. Never run as root, so it is safe here,
# unlike in install.
rebuild:
	rm -f $(addprefix $(BUILD_DIR)/,$(BINARIES))
	@$(MAKE) --no-print-directory build

dist:
	@for a in $(DIST_ARCHES); do \
		$(MAKE) --no-print-directory package-tarball package-deb ARCH=$$a || exit 1; \
	done
	@cd $(DIST_DIR) && sha256sum $(DIST_FILES) > SHA256SUMS
	@echo "pshield: release artifacts in $(DIST_DIR)/:"
	@cd $(DIST_DIR) && ls -1 $(DIST_FILES) SHA256SUMS
	@echo "--- SHA256SUMS ---"
	@cat $(DIST_DIR)/SHA256SUMS

package-tarball: rebuild
	@rm -rf $(DIST_DIR)/tar
	$(INSTALL) -d $(DIST_DIR)
	$(INSTALL) -d $(DIST_DIR)/tar/pshield/bin
	$(INSTALL) -d $(DIST_DIR)/tar/pshield/share/pshield
	$(INSTALL) -d $(DIST_DIR)/tar/pshield/systemd
	$(INSTALL) -m 755 $(addprefix $(BUILD_DIR)/,$(BINARIES)) $(DIST_DIR)/tar/pshield/bin/
	$(INSTALL) -m 644 $(VENDOR_YAML) $(DIST_DIR)/tar/pshield/share/pshield/
	$(INSTALL) -d $(DIST_DIR)/tar/pshield/share/pshield/proxy
	$(INSTALL) -m 644 $(PROXY_YAML) $(DIST_DIR)/tar/pshield/share/pshield/proxy/
	$(INSTALL) -m 644 $(TRACE_LIBS) $(DIST_DIR)/tar/pshield/share/pshield/
	$(INSTALL) -m 644 config/config.yaml $(DIST_DIR)/tar/pshield/share/pshield/config.yaml.example
	$(RENDER) systemd/pshield-service.service.in > $(DIST_DIR)/tar/pshield/systemd/pshield-service.service
	$(INSTALL) -d $(DIST_DIR)/tar/pshield/apparmor
	$(RENDER) apparmor/pshield-service.in > $(DIST_DIR)/tar/pshield/apparmor/pshield-service
	$(RENDER) packaging/install.sh.in > $(DIST_DIR)/tar/pshield/install.sh
	chmod 644 $(DIST_DIR)/tar/pshield/systemd/pshield-service.service $(DIST_DIR)/tar/pshield/apparmor/pshield-service
	chmod 755 $(DIST_DIR)/tar/pshield/install.sh
	$(INSTALL) -m 644 LICENSE $(DIST_DIR)/tar/pshield/LICENSE
	$(INSTALL) -m 644 packaging/copyright $(DIST_DIR)/tar/pshield/COPYRIGHT
	$(INSTALL) -m 644 LICENSES/Apache-2.0.txt $(DIST_DIR)/tar/pshield/LICENSE.Apache-2.0
	$(INSTALL) -m 644 LICENSES/CC0-1.0.txt $(DIST_DIR)/tar/pshield/LICENSE.CC0-1.0
	@echo "$(VERSION)" > $(DIST_DIR)/tar/pshield/VERSION
	# Modes from the files, not the umask (install -d sets only the last directory's); then name order, the commit's
	# time, and no gzip timestamp: the same commit always gives the same tarball.
	chmod -R u+rwX,go=rX $(DIST_DIR)/tar/pshield
	tar -C $(DIST_DIR)/tar --sort=name --mtime=@$(SOURCE_DATE_EPOCH) --owner=0 --group=0 --numeric-owner \
		--transform 's,^pshield,pshield-$(VERSION)-linux-$(ARCH),' \
		--use-compress-program='gzip -n' -cf $(DIST_DIR)/$(TARBALL) pshield
	@rm -rf $(DIST_DIR)/tar

# Debian and Ubuntu are glibc, so the .deb carries only the glibc trace build.
# A .deb installs under $(DEB_PREFIX), so any other PREFIX re-runs this target
# with that one, and the binaries are built for it.
ifneq ($(PREFIX),$(DEB_PREFIX))
package-deb:
	@$(MAKE) --no-print-directory package-deb PREFIX=$(DEB_PREFIX)
else
package-deb: rebuild
	@command -v dpkg-deb >/dev/null || { echo "package-deb: dpkg-deb not found (install dpkg-dev)" >&2; exit 1; }
	@rm -rf $(DIST_DIR)/deb
	$(INSTALL) -d $(DIST_DIR)
	$(INSTALL) -d $(DIST_DIR)/deb/DEBIAN
	$(INSTALL) -d $(DIST_DIR)/deb$(BIN_DIR)
	$(INSTALL) -d $(DIST_DIR)/deb$(SHARE_DIR)
	$(INSTALL) -d $(DIST_DIR)/deb$(UNIT_DIR)
	$(INSTALL) -d $(DIST_DIR)/deb/etc/apparmor.d
	$(INSTALL) -m 755 $(addprefix $(BUILD_DIR)/,$(BINARIES)) $(DIST_DIR)/deb$(BIN_DIR)/
	$(INSTALL) -m 644 $(VENDOR_YAML) $(DIST_DIR)/deb$(SHARE_DIR)/
	$(INSTALL) -d $(DIST_DIR)/deb$(SHARE_DIR)/proxy
	$(INSTALL) -m 644 $(PROXY_YAML) $(DIST_DIR)/deb$(SHARE_DIR)/proxy/
	$(INSTALL) -m 644 $(BUILD_DIR)/libpshield-trace.so $(DIST_DIR)/deb$(SHARE_DIR)/
	$(INSTALL) -m 644 config/config.yaml $(DIST_DIR)/deb$(SHARE_DIR)/config.yaml.example
	$(RENDER) systemd/pshield-service.service.in > $(DIST_DIR)/deb$(UNIT_DIR)/pshield-service.service
	$(RENDER) apparmor/pshield-service.in > $(DIST_DIR)/deb/etc/apparmor.d/pshield-service
	chmod 644 $(DIST_DIR)/deb$(UNIT_DIR)/pshield-service.service $(DIST_DIR)/deb/etc/apparmor.d/pshield-service
	$(INSTALL) -d $(DIST_DIR)/deb/usr/share/doc/pshield
	$(INSTALL) -m 644 packaging/copyright $(DIST_DIR)/deb/usr/share/doc/pshield/copyright
	sed -e 's,@VERSION@,$(PKG_VERSION),' -e 's,@ARCH@,$(ARCH),' -e 's,@MAINTAINER@,$(MAINTAINER),' \
		packaging/deb/control.in > $(DIST_DIR)/deb/DEBIAN/control
	$(INSTALL) -m 644 packaging/deb/conffiles $(DIST_DIR)/deb/DEBIAN/conffiles
	$(INSTALL) -m 755 packaging/deb/preinst $(DIST_DIR)/deb/DEBIAN/preinst
	$(INSTALL) -m 755 packaging/deb/postinst $(DIST_DIR)/deb/DEBIAN/postinst
	$(INSTALL) -m 755 packaging/deb/prerm $(DIST_DIR)/deb/DEBIAN/prerm
	chmod -R u+rwX,go=rX $(DIST_DIR)/deb
	# xz named, not dpkg's default, which differs between distributions (Ubuntu's is zstd) and would change the bytes.
	dpkg-deb --root-owner-group -Zxz --build $(DIST_DIR)/deb $(DIST_DIR)/$(DEB)
	@rm -rf $(DIST_DIR)/deb
endif

# ---------------------------------------------------------------------------
# Documentation site (www/)
#
# Next.js App Router + @next/mdx + Mantine (all UI), emitted as
# a static export to www/out/. Node is a dev-time
# dependency only — nothing here is needed to build or run pshield itself, and
# none of these targets are wired into `all`, `build`, `test`, or `dist`.
#
#   make www-preview    dev server with hot reload  <- the usual one
#   make www-build      static export to www/out
#   make www-serve      serve www/out as a static host would
# ---------------------------------------------------------------------------

# Fail with an explanation rather than "npm: command not found".
www-check-node:
	@command -v $(NPM) >/dev/null 2>&1 || { \
		echo "www: $(NPM) not found on PATH." >&2; \
		echo "     The site needs Node 20.9+ (dev-time only; pshield itself does not)." >&2; \
		echo "     Install it, or: nvm install --lts && nvm use --lts" >&2; \
		exit 1; \
	}

# Dependencies are installed by a stamp-file rule, so the common path runs no
# npm at all.
#
# `npm install` rather than `npm ci`: ci deletes node_modules and rebuilds the
# tree from scratch every single time, which is slow, and it refuses to run when
# package.json and package-lock.json disagree — exactly what a dependency bump
# produces. install is incremental, is close to a no-op when the tree is already
# in sync, and refreshes the lockfile when package.json moves.
#
# The stamp is touched *after* the install so it is newer than the lockfile npm
# just wrote. A `git pull` that brings a newer lockfile therefore triggers a
# reinstall, while an unchanged tree does not.
#
# `make www-ci` runs `npm ci` instead, for a fresh build: with a cold cache the
# clean tree costs nothing extra, and its refusal to tolerate lockfile drift is
# the behaviour you want there.
WWW_STAMP := $(WWW_DIR)/node_modules/.make-stamp
WWW_DEPS  := $(WWW_DIR)/package.json $(wildcard $(WWW_DIR)/package-lock.json)

$(WWW_STAMP): $(WWW_DEPS) | www-check-node
	@echo "www: npm install (dependencies changed)"
	@cd $(WWW_DIR) && $(NPM) install
	@mkdir -p $(dir $@) && touch $@

# Phony alias. Does nothing when the stamp is current — that is the point.
# `make www-clean` forces a full reinstall next time.
www-install: $(WWW_STAMP)

# Reproducible install for a fresh build: clean tree, lockfile is
# authoritative, drift is a hard failure.
www-ci: www-check-node
	@cd $(WWW_DIR) && $(NPM) ci

# Next compiles a route on its first request, and the first one after a restart
# takes seconds. A background curl requests / as soon as the server accepts
# connections, so that compile overlaps with you switching to the browser.
# Its output is discarded (Next logs the request itself), and it gives up
# after ~60s of refused connections, because a background job in a
# non-interactive shell ignores Ctrl-C and must end on its own. Skipped
# without curl.
define www-warm
if command -v curl >/dev/null 2>&1; then \
	i=0; \
	while [ $$i -lt 120 ]; do \
		curl -s -o /dev/null --noproxy '*' --max-time 120 http://$(WWW_HOST):$(WWW_PORT)/ && break; \
		i=$$((i + 1)); sleep 0.5; \
	done; \
fi
endef

www-preview: $(WWW_STAMP)
	@echo "www: starting dev server on http://$(WWW_HOST):$(WWW_PORT) (warming / in the background)"
	@( $(www-warm) ) & cd $(WWW_DIR) && $(NPM) run dev -- --hostname $(WWW_HOST) --port $(WWW_PORT)

www-build: $(WWW_STAMP)
	@cd $(WWW_DIR) && $(NPM) run build
	@echo "www: static export written to $(WWW_DIR)/out/"
	@du -sh $(WWW_DIR)/out 2>/dev/null || true

# Serve the export over plain HTTP. `next build` with trailingSlash: true emits
# a directory per route, so a dumb static server resolves index.html the same
# way a static host does — which makes this a truthful check of the exported
# site, unlike the dev server.
www-serve: www-build
	@echo "www: serving $(WWW_DIR)/out on http://$(WWW_HOST):$(WWW_PORT) (Ctrl-C to stop)"
	@cd $(WWW_DIR)/out && python3 -m http.server --bind $(WWW_HOST) $(WWW_PORT)

www-typecheck: $(WWW_STAMP)
	@cd $(WWW_DIR) && $(NPM) run typecheck

# Drops build caches but keeps node_modules, so no reinstall follows.
#
# Reach for this after changing the bundler, the Next major, or the MDX
# pipeline. `.next` accumulates per-bundler artifacts side by side — a webpack
# `build-manifest.json` can sit next to Turbopack's `dev/` for hours — and a
# stale client-reference manifest surfaces as a browser ChunkLoadError during
# hydration rather than as a build failure.
www-clean-cache:
	rm -rf $(WWW_DIR)/.next $(WWW_DIR)/out

www-clean:
	rm -rf $(WWW_DIR)/.next $(WWW_DIR)/out $(WWW_DIR)/node_modules
