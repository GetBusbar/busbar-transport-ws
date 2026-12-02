#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The Autobahn subject's native target: the engine runner's `ws-target` (it replaced this repo's
# native_ws_target example, which needed busbar-plugin-test). Same argv and READY/STOP/REPORT protocol:
#   native-target.sh <linked|signed-drop-in> READY STOP REPORT <normal|mutant>
# and inserts the library under test (BUSBAR_PLUGIN_CDYLIB, the gate-built cdylib packed into BUSBAR_CONFORMANCE_SELF_PACK) as
# the engine's IMAGE argument: ws-target admits a raw stamped library, not a pack archive. The engine sees
#   busbar-plugin-conformance ws-target <mode> IMAGE READY STOP REPORT <leg>
# The engine runner is $BUSBAR_PLUGIN_CONFORMANCE_BIN when set (an explicit path), else `busbar-plugin-conformance` on PATH.
export BUSBAR_CONFORMANCE_WS_SETTINGS="${BUSBAR_CONFORMANCE_WS_SETTINGS:-{\"limits.request_body_max_bytes\":67108864\}}"
export BUSBAR_CONFORMANCE_FORMER_NAMES="${BUSBAR_CONFORMANCE_FORMER_NAMES:-ws}"
bin="${BUSBAR_PLUGIN_CONFORMANCE_BIN:-busbar-plugin-conformance}"
exec "$bin" ws-target "$1" "${BUSBAR_PLUGIN_CDYLIB:?BUSBAR_PLUGIN_CDYLIB (the library under test) is required}" "${@:2}"
