#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The `ws` suite of testing/conformance/suites.tsv: Autobahn|Testsuite (RFC 6455) through this repo's OWN
# harness (testing/ws-conformance), in four legs, and one verdict:
#   1. CONTROL           Autobahn's own testee server, a known-good third-party peer       (run.sh --control)
#   2. NEGATIVE CONTROL  the same server behind a corrupting relay, MUST be red              (run.sh --negative-control)
#   3. SUBJECT           core's published test-harness build at .busbar-ref with this repo's packaged cdylib
#                        (harness-signed), the http transport and the memory store dropped in, over core's
#                        harness ws echo route                                                (run.sh --subject)
#   4. MUTANT            the same host over the echo route's mutant (one byte of the first echoed message
#                        flipped), MUST be red                                                (run.sh --mutant)
# All four always run. `pass` only when all four hold; a subject that cannot be booted is `fail` (armed).
# Writes $CONFORMANCE_OUT/verdict.json. Nothing here builds anything (busbar-transport-ws #11): no core build, no
# cargo, no Python, no Node. Autobahn runs from its pinned, cached image (the ws instrument at
# /opt/busbar-conformance/ws, busbar-release ci/instruments.tsv); needs docker, jq and curl on the runner.
set -uo pipefail
: "${CONFORMANCE_OUT:?}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN="$repo/testing/ws-conformance/scripts/run.sh"
say() { printf 'ws: %s\n' "$*" >&2; }

tools_rc=0
[ -f /opt/busbar-conformance/ws/image-id ] && [ -f /opt/busbar-conformance/ws/autobahn-testsuite.tar.gz ] || tools_rc=1
for t in docker jq curl; do command -v "$t" >/dev/null 2>&1 || { say "$t is not on PATH"; tools_rc=1; }; done

export WS_REPORTS_DIR="$CONFORMANCE_OUT/reports"
rm -rf "$WS_REPORTS_DIR"
c_rc=0; n_rc=0; s_rc=0; m_rc=0
leg_start=$SECONDS
leg_done() { say "leg $1 took $((SECONDS - leg_start))s"; leg_start=$SECONDS; }
say "=== leg 1: control"; bash "$RUN" --control >&2 || c_rc=$?; leg_done control
say "=== leg 2: negative control"; bash "$RUN" --negative-control >&2 || n_rc=$?; leg_done negative-control
say "=== leg 3: subject"; bash "$RUN" --subject >&2 || s_rc=$?; leg_done subject
say "=== leg 4: mutant (the subject's own negative control)"; bash "$RUN" --mutant >&2 || m_rc=$?; leg_done mutant
say "legs: control=$c_rc negative-control=$n_rc subject=$s_rc mutant=$m_rc"

status_of() { jq -r '.status // "none"' "$WS_REPORTS_DIR/$1/verdict.json" 2>/dev/null || echo none; }
reason_of() { [ -s "$WS_REPORTS_DIR/$1/reason" ] && printf ': %s' "$(head -c 600 "$WS_REPORTS_DIR/$1/reason")"; }
cs="$(status_of control)"; ss="$(status_of subject)"
why=""
add() { why="${why:+$why; }$1"; }
[ "$tools_rc" -eq 0 ] || add "pinned offline Autobahn instrument or runner tools unavailable (exit $tools_rc)"
if [ "$c_rc" -eq 3 ] || [ "$n_rc" -eq 3 ] || [ "$s_rc" -eq 3 ] || [ "$m_rc" -eq 3 ]; then
  add "pinned offline Autobahn instrument is unavailable"
else
  { [ "$c_rc" -eq 0 ] && [ "$cs" = pass ]; } || add "the control leg did not pass (exit $c_rc, verdict $cs)"
  [ "$n_rc" -eq 0 ] || add "the negative control was not graded red as required (exit $n_rc)"
  { [ "$s_rc" -eq 0 ] && [ "$ss" = pass ]; } || add "the subject leg did not pass (exit $s_rc, verdict $ss)$(reason_of subject); see reports/subject"
  [ "$m_rc" -eq 0 ] || add "the mutant was not graded red as required (exit $m_rc)$(reason_of mutant): the suite cannot fail because of the subject"
fi
if [ -n "$why" ]; then st=fail; else st=pass; fi
jq -n --arg st "$st" --arg why "$why" '{suite:"ws", status:$st, armed:true, standard:"RFC 6455 WebSocket Protocol (Autobahn|Testsuite)", plan:"Autobahn|Testsuite fuzzingclient, full default case set", spec_version:"autobahn-testsuite 25.10.1"} + (if $why == "" then {} else {reason:$why} end)' > "$CONFORMANCE_OUT/verdict.json"
cat "$CONFORMANCE_OUT/verdict.json"
[ "$st" = pass ]
