#!/bin/bash
# SPDX-FileCopyrightText: 2026 Zentic Software Inc.
# SPDX-License-Identifier: MPL-2.0
#
# Example workspace action. A sandboxed tool runs this script at its usual path,
# and the line below hands the call to the approved copy, which runs outside the
# sandbox. Outside a sandbox the line does nothing.
#
# Usage: example-action.sh hello|fail
[ -n "${PSHIELD:-}" ] && exec pshield actions run example "$@"

set -euo pipefail

# Arguments and stdin come from the sandboxed tool: accept known values only.
case "${1:-}" in
	hello | fail) ;;
	*)
		echo "usage: example-action.sh hello|fail" >&2
		exit 2
		;;
esac

# $0 is the approved copy when this runs as an action, so find the project this way.
cd "${PSHIELD_PROJECT_ROOT:-$PWD}"

if [ -e /run/pshield/proxy.sock ]; then where="inside a sandbox"; else where="outside the sandbox"; fi
echo "example action: running $where, as action ${PSHIELD_ACTION:-<none>}, in $PWD"

# This script has your full access. Sandbox the steps that do not need it:
#   pshield run uv sync

if [ "$1" = fail ]; then exit 3; fi
