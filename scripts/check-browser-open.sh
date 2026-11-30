#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Zentic Software Inc.
# SPDX-License-Identifier: MPL-2.0

#
# check-browser-open.sh — verify that a sandboxed tool can open a browser
# through the D-Bus desktop portal (org.freedesktop.portal.Desktop / OpenURI).
#
# This is the path Claude Code (and other CLI/GUI tools) use for OAuth/OIDC
# logins: the tool runs `xdg-open <url>`, GIO_USE_PORTALS=1 routes that to the
# host's xdg-desktop-portal over the filtered D-Bus socket, and the host opens
# the user's real browser. No browser binary or network access is needed inside
# the sandbox — only the portal D-Bus name.
#
# IMPORTANT: run this *inside the sandbox* you want to test, otherwise it just
# reports the host's (always-working) view. To test a sandboxed tool, have the
# tool run it, or run it under the same profile, e.g. the claude profile:
#
#     pshield run claude bash scripts/check-browser-open.sh
#
# Usage:
#     scripts/check-browser-open.sh            # read-only diagnostics + verdict
#     scripts/check-browser-open.sh --open     # also really open a test URL
#     scripts/check-browser-open.sh --open URL # open a specific URL
#
# Exit status: 0 if the browser-open path is functional, 1 otherwise.

set -u

PORTAL_NAME="org.freedesktop.portal.Desktop"
PORTAL_PATH="/org/freedesktop/portal/desktop"
TEST_URL="https://example.com/"
DO_OPEN=0

while [ $# -gt 0 ]; do
	case "$1" in
		--open)
			DO_OPEN=1
			if [ $# -ge 2 ] && [ "${2#-}" = "$2" ]; then
				TEST_URL="$2"
				shift
			fi
			;;
		-h | --help)
			sed -n '/^# check-browser-open\.sh/,/^# Exit status/p' "$0" | sed 's/^# \{0,1\}//'
			exit 0
			;;
		*)
			echo "unknown argument: $1 (try --help)" >&2
			exit 2
			;;
	esac
	shift
done

fail=0
note() { printf '  %s\n' "$*"; }
ok() { printf '  \033[32mPASS\033[0m  %s\n' "$*"; }
bad() {
	printf '  \033[31mFAIL\033[0m  %s\n' "$*"
	fail=1
}
warn() { printf '  \033[33mWARN\033[0m  %s\n' "$*"; }

echo "== environment =="
if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
	ok "DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS"
else
	bad "DBUS_SESSION_BUS_ADDRESS is unset — no session bus to reach the portal"
fi

if [ "${GIO_USE_PORTALS:-}" = "1" ]; then
	ok "GIO_USE_PORTALS=1 (xdg-open/gio will route through the portal)"
else
	warn "GIO_USE_PORTALS is not 1 — inside a sandbox, xdg-open falls back to launching a browser binary that is not mounted, so the open will fail"
fi

bus_sock="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/bus"
if [ -S "$bus_sock" ]; then
	ok "session bus socket present: $bus_sock"
else
	bad "session bus socket missing: $bus_sock"
fi

echo "== tools =="
for t in xdg-open gio gdbus; do
	if command -v "$t" >/dev/null 2>&1; then
		ok "$t found ($(command -v "$t"))"
	elif [ "$t" = "xdg-open" ]; then
		bad "$t not found — Claude Code shells out to xdg-open to open URLs"
	else
		warn "$t not found (xdg-open may still work without it)"
	fi
done

echo "== portal reachability =="
if command -v gdbus >/dev/null 2>&1; then
	owner=$(gdbus call --session \
		--dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
		--method org.freedesktop.DBus.GetNameOwner "$PORTAL_NAME" 2>&1)
	if printf '%s' "$owner" | grep -q "^('"; then
		ok "$PORTAL_NAME is owned on the bus → $owner"
	else
		bad "$PORTAL_NAME has no owner / unreachable: $owner"
	fi

	# Introspecting the portal object proves the xdg-dbus-proxy --talk rule
	# actually permits *calling* the portal, not just reaching the bus driver.
	intro=$(gdbus introspect --session --dest "$PORTAL_NAME" \
		--object-path "$PORTAL_PATH" 2>&1)
	if printf '%s' "$intro" | grep -q 'interface org.freedesktop.portal.OpenURI'; then
		ok "OpenURI interface reachable through the filtered socket (talk rule OK)"
	else
		bad "cannot introspect OpenURI — the dbus.session.talk rule is not granting org.freedesktop.portal.Desktop"
		note "$(printf '%s' "$intro" | head -1)"
	fi
else
	warn "gdbus unavailable — skipping portal reachability checks"
fi

echo
if [ "$fail" -eq 0 ]; then
	printf '\033[32mVERDICT: browser-open path is functional.\033[0m\n'
else
	printf '\033[31mVERDICT: browser-open path is BROKEN — see FAIL lines above.\033[0m\n'
fi

if [ "$DO_OPEN" -eq 1 ]; then
	echo
	echo "== live open (this should pop a browser on the host) =="
	note "opening: $TEST_URL"
	if command -v xdg-open >/dev/null 2>&1; then
		if xdg-open "$TEST_URL" >/dev/null 2>&1; then
			ok "xdg-open returned success — check the host for a new browser tab"
		else
			bad "xdg-open exited non-zero"
			if command -v gdbus >/dev/null 2>&1; then
				note "retrying via the portal directly (OpenURI.OpenURI)..."
				if gdbus call --session --dest "$PORTAL_NAME" \
					--object-path "$PORTAL_PATH" \
					--method org.freedesktop.portal.OpenURI.OpenURI \
					"" "$TEST_URL" "{}" >/dev/null 2>&1; then
					ok "direct portal OpenURI succeeded — xdg-open itself is the problem, not the portal"
				else
					bad "direct portal OpenURI also failed"
				fi
			fi
		fi
	else
		bad "xdg-open not available; cannot perform live open"
	fi
fi

exit "$fail"
