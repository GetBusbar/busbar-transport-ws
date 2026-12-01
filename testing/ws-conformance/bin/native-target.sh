#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The Autobahn subject's native target: the engine runner's `ws-target` (it replaced this repo's
# native_ws_target example, which needed busbar-plugin-test). Same argv and READY/STOP/REPORT protocol:
#   native-target.sh <linked|signed-drop-in> READY STOP REPORT <normal|mutant>
# Needs `busbar-plugin-conformance` (the engine's build artifact) on PATH.
export BUSBAR_CONFORMANCE_WS_SETTINGS="${BUSBAR_CONFORMANCE_WS_SETTINGS:-{\"limits.request_body_max_bytes\":67108864\}}"
export BUSBAR_CONFORMANCE_FORMER_NAMES="${BUSBAR_CONFORMANCE_FORMER_NAMES:-ws}"
exec busbar-plugin-conformance ws-target "$@"
