#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The `ws` suite of testing/conformance/suites.tsv: Autobahn|Testsuite (RFC 6455) through this repo's OWN
# harness (testing/ws-conformance), in four legs, and one verdict:
#   1. CONTROL           the strict std-only reference echo peer       (run.sh --control)
#   2. NEGATIVE CONTROL  the deliberately broken echo peer, MUST be red (run.sh --negative-control)
#   3. SUBJECT           this repo's ws door, linked and as the cdylib core admits, served by the plugin test
#                        facade's stream target (examples/ws_target; run.sh --subject), one Autobahn per image
#   4. MUTANT            the same target with one wire byte of its first EMIT flipped, MUST be red (run.sh --mutant)
# All four always run. `pass` only when all four hold; a subject that cannot be built or booted is
# `fail` (armed). Writes $CONFORMANCE_OUT/verdict.json. Nothing here builds core: the target is a test-only
# example of this repo's plugin crate over core's published binary's facade at .busbar-ref. Needs the staged ws bundle (/opt/busbar-conformance/ws), node 22 and jq.
set -uo pipefail
: "${CONFORMANCE_OUT:?}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN="$repo/testing/ws-conformance/scripts/run.sh"
say() { printf 'ws: %s\n' "$*" >&2; }

# Node 22 judges Autobahn's report and runs the broken peer. The policy's suite loop does not stage it,
# so take it from this repo's own sha-pinned, cached tools.sh unless the runner already has node.
command -v node >/dev/null 2>&1 || . "$repo/testing/conformance/tools.sh" node || { say "node 22 is unavailable"; exit 1; }

tools_rc=0
[ -x /opt/busbar-conformance/ws/bin/wstest ] && \
  [ -f /opt/busbar-conformance/ws/node_modules/ws/wrapper.mjs ] || tools_rc=1

export WS_REPORTS_DIR="$CONFORMANCE_OUT/reports"
rm -rf "$WS_REPORTS_DIR"
c_rc=0; n_rc=0; s_rc=0; m_rc=0
leg_start=$SECONDS
leg_done() { say "leg $1 took $((SECONDS - leg_start))s"; leg_start=$SECONDS; }
say "=== leg 1: control"; bash "$RUN" --control >&2 || c_rc=$?; leg_done control
say "=== leg 2: negative control"
if [ "$tools_rc" -ne 0 ]; then say "pinned offline judge/peer bundle is missing: the broken peer cannot start"; n_rc=1; else bash "$RUN" --negative-control >&2 || n_rc=$?; fi; leg_done negative-control
say "=== leg 3: subject"; bash "$RUN" --subject >&2 || s_rc=$?; leg_done subject
say "=== leg 4: mutant (the target's own negative control)"; bash "$RUN" --mutant >&2 || m_rc=$?; leg_done mutant
say "legs: control=$c_rc negative-control=$n_rc subject=$s_rc mutant=$m_rc"

status_of() { jq -r '.status // "none"' "$WS_REPORTS_DIR/$1/verdict.json" 2>/dev/null || echo none; }
cs="$(status_of control)"; ss="$(status_of subject)"
why=""
add() { why="${why:+$why; }$1"; }
[ "$tools_rc" -eq 0 ] || add "pinned offline judge/peer bundle unavailable (exit $tools_rc)"
if [ "$c_rc" -eq 3 ] || [ "$n_rc" -eq 3 ] || [ "$s_rc" -eq 3 ] || [ "$m_rc" -eq 3 ]; then
  add "pinned offline Autobahn instrument is unavailable"
else
  { [ "$c_rc" -eq 0 ] && [ "$cs" = pass ]; } || add "the control leg did not pass (exit $c_rc, verdict $cs)"
  { [ "$n_rc" -eq 0 ] || [ "$tools_rc" -ne 0 ]; } || add "the negative control was not graded red as required (exit $n_rc)"
  { [ "$s_rc" -eq 0 ] && [ "$ss" = pass ]; } || add "the subject leg did not pass (exit $s_rc, verdict $ss); see reports/subject"
  [ "$m_rc" -eq 0 ] || add "the mutant was not graded red as required (exit $m_rc): the suite cannot fail because of the plugin"
fi
if [ -n "$why" ]; then st=fail; else st=pass; fi
jq -n --arg st "$st" --arg why "$why" '{suite:"ws", status:$st, armed:true, standard:"RFC 6455 WebSocket Protocol (Autobahn|Testsuite)", plan:"Autobahn|Testsuite fuzzingclient, full default case set", spec_version:"autobahn-testsuite 25.10.1"} + (if $why == "" then {} else {reason:$why} end)' > "$CONFORMANCE_OUT/verdict.json"
cat "$CONFORMANCE_OUT/verdict.json"
[ "$st" = pass ]
