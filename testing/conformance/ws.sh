#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The `ws` suite of testing/conformance/suites.tsv: Autobahn|Testsuite (RFC 6455) through this repo's OWN
# harness (testing/ws-conformance), in four live runs and one verdict:
#   1. CONTROL           Autobahn's own testee server, a known-good third-party peer       (run.sh --control)
#   2. NEGATIVE CONTROL  the same server behind a corrupting relay, MUST be red              (run.sh --negative-control)
#   3. SUBJECT          SDK native host target, the production-admitted signed drop-in (the only image)  (run.sh --subject)
#   4. MUTANT           the same image with actual first-message corruption, MUST be caught         (run.sh --mutant)
# All four always run; only the subject leg grades the verdict, the controls and the mutant are reported as control health.
# Writes $CONFORMANCE_OUT/verdict.json and report.json (bin/report.sh, counted from Autobahn's index.json files).
# No core build; the native target is the runner's ws-target (bin/native-target.sh); no Python of ours, no Node.
# Autobahn runs natively from its pinned, staged bundle (the ws instrument at /opt/busbar-conformance/ws, busbar-release
# conformance/instruments.tsv: wstest over a private PyPy); needs jq and curl, and docker for the negative control's relay only.
set -uo pipefail
: "${CONFORMANCE_OUT:?}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN="$repo/testing/ws-conformance/scripts/run.sh"
say() { printf 'ws: %s\n' "$*" >&2; }

tools_rc=0
# The native instrument (run.sh --instrument: the staged bundle's wstest and instrument-id); docker only for the
# negative control's busybox relay.
instrument_id="$(bash "$RUN" --instrument 2>/dev/null)" || { say "the pinned native Autobahn instrument is unavailable"; tools_rc=1; }
for t in jq curl timeout sha256sum; do command -v "$t" >/dev/null 2>&1 || { say "$t is not on PATH"; tools_rc=1; }; done
# docker is used only by the negative control's busybox relay (a control, not the subject): its absence marks that control not-run (report.json), never a tools failure.
docker_ok=1; command -v docker >/dev/null 2>&1 || { say "docker is not on PATH: the negative control is not-run"; docker_ok=0; }

# The release gate (busbar-release gate.rs suite_env) provides BUSBAR_PLUGIN_CDYLIB (the release cdylib it packed into
# BUSBAR_CONFORMANCE_SELF_PACK) but neither the native target nor the cdylib digest run.sh requires. Derive both when unset:
# the digest is the packed library's own sha256; the target is the engine runner's `ws-target` (bin/native-target.sh),
# which needs no cargo build. Values a runner already supplies are left alone.
# The expected library digest is the sha256 of BUSBAR_PLUGIN_CDYLIB, the same file ws-target admits (the gate's
# BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256 is the PACK's digest, not the library's, so it cannot stand in here).
if [ -z "${BUSBAR_PLUGIN_CDYLIB_SHA256:-}" ] && [ -f "${BUSBAR_PLUGIN_CDYLIB:-}" ]; then
  BUSBAR_PLUGIN_CDYLIB_SHA256="$(sha256sum <"$BUSBAR_PLUGIN_CDYLIB" | cut -d' ' -f1)"
  export BUSBAR_PLUGIN_CDYLIB_SHA256
fi
if [ -z "${BUSBAR_WS_NATIVE_TARGET:-}" ]; then
  export BUSBAR_WS_NATIVE_TARGET="$repo/testing/ws-conformance/bin/native-target.sh"
fi

export WS_REPORTS_DIR="$CONFORMANCE_OUT/reports"
rm -rf "$WS_REPORTS_DIR"
mkdir -p "$WS_REPORTS_DIR"
leg_logs="$(mktemp -d)"
lane_pids=()
cleanup_legs() {
  local p
  for p in "${lane_pids[@]:-}"; do
    [ -n "$p" ] || continue
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$leg_logs"
}
trap cleanup_legs EXIT
all_start=$SECONDS
# The four legs use disjoint loopback ports (control=19101, negative-control=19102/19103,
# subject and mutant ephemeral), disjoint PID-scoped container/process names, and disjoint
# report subdirectories. Run 1 leg per vCPU so timing-sensitive 16 MiB stress cases in
# --subject never suffer CPU oversubscription: 4 concurrent lanes on >=4-vCPU VMs, else 2.
cpus="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 2)"
if [ "$cpus" -ge 4 ]; then
  say "running 4 concurrent lanes on ${cpus}-vCPU host"
  ( c_exit=0; bash "$RUN" --control >"$leg_logs/control.log" 2>&1 || c_exit=$?; printf '%s\n' "$c_exit" >"$leg_logs/control.rc" ) &
  lane_pids+=("$!")
  ( n_exit=1; if [ "$docker_ok" = 1 ]; then n_exit=0; bash "$RUN" --negative-control >"$leg_logs/negative-control.log" 2>&1 || n_exit=$?; fi; printf '%s\n' "$n_exit" >"$leg_logs/negative-control.rc" ) &
  lane_pids+=("$!")
  ( s_exit=0; bash "$RUN" --subject >"$leg_logs/subject.log" 2>&1 || s_exit=$?; printf '%s\n' "$s_exit" >"$leg_logs/subject.rc" ) &
  lane_pids+=("$!")
  ( m_exit=0; bash "$RUN" --mutant >"$leg_logs/mutant.log" 2>&1 || m_exit=$?; printf '%s\n' "$m_exit" >"$leg_logs/mutant.rc" ) &
  lane_pids+=("$!")
else
  say "running 2 concurrent lanes on ${cpus}-vCPU host"
  (
    c_exit=0
    bash "$RUN" --control >"$leg_logs/control.log" 2>&1 || c_exit=$?
    printf '%s\n' "$c_exit" >"$leg_logs/control.rc"
    s_exit=0
    bash "$RUN" --subject >"$leg_logs/subject.log" 2>&1 || s_exit=$?
    printf '%s\n' "$s_exit" >"$leg_logs/subject.rc"
  ) &
  lane_pids+=("$!")
  (
    n_exit=1
    if [ "$docker_ok" = 1 ]; then
      n_exit=0
      bash "$RUN" --negative-control >"$leg_logs/negative-control.log" 2>&1 || n_exit=$?
    fi
    printf '%s\n' "$n_exit" >"$leg_logs/negative-control.rc"
    m_exit=0
    bash "$RUN" --mutant >"$leg_logs/mutant.log" 2>&1 || m_exit=$?
    printf '%s\n' "$m_exit" >"$leg_logs/mutant.rc"
  ) &
  lane_pids+=("$!")
fi

for p in "${lane_pids[@]}"; do
  wait "$p" || true
done
lane_pids=()
c_rc="$(cat "$leg_logs/control.rc" 2>/dev/null || echo 1)"
n_rc="$(cat "$leg_logs/negative-control.rc" 2>/dev/null || echo 1)"
s_rc="$(cat "$leg_logs/subject.rc" 2>/dev/null || echo 1)"
m_rc="$(cat "$leg_logs/mutant.rc" 2>/dev/null || echo 1)"

for leg in control negative-control subject mutant; do
  say "=== leg: $leg"
  [ ! -f "$leg_logs/$leg.log" ] || cat "$leg_logs/$leg.log" >&2
done
say "2-lane parallel legs took $((SECONDS - all_start))s"
say "legs: control=$c_rc negative-control=$n_rc subject=$s_rc mutant=$m_rc"

status_of() { jq -r '.status // "none"' "$WS_REPORTS_DIR/$1/verdict.json" 2>/dev/null || echo none; }
# A leg's reason: its own, or (subject, mutant) each image's, which run.sh writes under <leg>-<image>.
reason_of() {
  local f
  for f in "$WS_REPORTS_DIR/$1/reason" "$WS_REPORTS_DIR/$1"-*/reason; do
    [ -s "$f" ] && printf ': %s' "$(head -c 600 "$f")"
  done
  return 0
}
# report.json (busbar.conformance.report/1): counts and controls from Autobahn's own index.json files, always written.
report_rc=0
bash "$repo/testing/ws-conformance/bin/report.sh" --reports "$WS_REPORTS_DIR" --out "$CONFORMANCE_OUT/report.json" \
  --control-rc "$c_rc" --negative-rc "$n_rc" --mutant-rc "$m_rc" --instrument-id "${instrument_id:-}" \
  || report_rc=$?
ss="$(status_of subject)"
why=""
add() {
  if [ -n "$why" ]; then
    why="$why; $1"
  else
    why="$1"
  fi
}
if [ "$report_rc" -ne 0 ]; then
  add "report.json generation failed (exit $report_rc)"
elif ! jq -se --argjson rc "$s_rc" '
  length == 1 and (.[0] |
    .schema == "busbar.conformance.report/1" and .suite.name == "autobahn-testsuite"
    and ([.total, .passed, .failed, .skipped] | all(type == "number" and . >= 0 and . == floor))
    and (.non_strict | type == "array") and .total == .passed + .failed + (.non_strict | length)
    and ($rc != 0 or (.total > 0 and .failed == 0))
    and (.controls | [.control, .negative_control, .mutant] | all(type == "string" and length > 0)))' \
    "$CONFORMANCE_OUT/report.json" >/dev/null; then
  add "report.json is missing or invalid"
fi
[ "$tools_rc" -eq 0 ] || add "pinned offline Autobahn instrument or runner tools unavailable (exit $tools_rc)"
# Ruling #39.2 (PM): the subject verdict is graded from the SUBJECT leg alone. The control, negative control and the mutant
# (a negative control: corrupting echo MUST be caught) are control health only: their states go into report.json "controls"
# (control, negative_control, mutant), written by bin/report.sh above, and never fail the subject verdict.
if [ "$s_rc" -eq 3 ]; then
  add "pinned offline Autobahn instrument is unavailable"
else
  { [ "$s_rc" -eq 0 ] && [ "$ss" = pass ]; } || add "the subject leg did not pass (exit $s_rc, verdict $ss)$(reason_of subject); see reports/subject"
fi
if [ -n "$why" ]; then st=fail; else st=pass; fi
jq -n --arg st "$st" --arg why "$why" '{suite:"ws", status:$st, armed:true, standard:"RFC 6455 WebSocket Protocol (Autobahn|Testsuite)", plan:"Autobahn|Testsuite fuzzingclient, full default case set, independent reference and relay controls, normal and mutant legs for the one production-admitted signed drop-in image; host target, kernel not present", spec_version:"autobahn-testsuite 25.10.1"} + (if $why == "" then {} else {reason:$why} end)' > "$CONFORMANCE_OUT/verdict.json"
cat "$CONFORMANCE_OUT/verdict.json"
[ "$st" = pass ]
