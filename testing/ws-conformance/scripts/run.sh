#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# WebSocket conformance harness driver: Autobahn|Testsuite against busbar's ws door, served by the plugin
# test facade's stream target (examples/ws_target: the door linked and as the cdylib core admits, each image on
# its own loopback listener), following the same control-always + subject-armed-or-red shape as the other
# protocol suites, plus the target's own negative control (--mutant).
#
# LIVE PROTOCOL EVALUATION IS CI-ONLY. `--selftest` checks synthetic parser fixtures and builds the subject;
# it needs Node, Cargo and BUSBAR_CHECKOUT.
# `--control` / `--negative-control` / `--subject` run the real
# digest-pinned Autobahn `fuzzingclient` from the controller-staged offline bundle.
#
# MODES
#   --selftest            check parser fixtures and build the subject (no live protocol evaluation)
#   --subject-arm          build the ws_target example and report whether it is ARMED
#   --control               run Autobahn against the known peer: ws-conformance-reference, a strict
#                           RFC 6455 echo server on the Rust standard library alone, independent of
#                           busbar's framer (native candidate namespace)
#   --negative-control      run Autobahn against the deliberately broken echo server (native candidate namespace); MUST be RED
#   --subject                run Autobahn against ws_target, both images at once, one Autobahn process each; ARMED OR RED
#   --mutant                 run Autobahn against ws_target --images linked --mutant (one wire byte of the first EMIT
#                           flipped); the suite MUST report failures, or the target proves nothing
#
# SCOPE: busbar's ws transport does not negotiate RFC 7692 permessage-deflate, so Autobahn scores
# every case in groups 12/13 (its permessage-deflate module) `UNIMPLEMENTED` against a peer that
# never asked for the extension — correctly, since nothing there is broken. This suite's claim
# (busbar's `conformance/registry.toml`, this crate's own `standard` field) is RFC 6455 alone, so the parser
# (`bin/parse-autobahn-report.mjs`) counts `UNIMPLEMENTED` as its own outcome, neither a pass nor a
# failure, rather than either excluding those cases (which would hide a REAL regression the day
# busbar starts answering the extension's handshake) or failing the suite over a spec it never
# claims to pass.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
PARSER="$ROOT/bin/parse-autobahn-report.mjs"
FIXTURES="$ROOT/fixtures"
# The required-extra entry runs this driver directly, before CONFORMANCE_OUT is
# assigned. Native qualification supplies a writable task-local TMPDIR there.
REPORTS_DIR="${WS_REPORTS_DIR:-${CONFORMANCE_OUT:-${TMPDIR:-/tmp}/ws-conformance}/reports}"

mode="${1:---selftest}"
pid=""; log=""; subject_dir=""; scratch_dir=""; tpid=""; tdir=""
stop_target() {
  # Closing the target's stdin ends its run: it judges what it served and exits (0 served, 1 not served).
  target_rc=0
  if [ -n "$tpid" ]; then
    exec 9>&-
    wait "$tpid" 2>/dev/null || target_rc=$?
    tpid=""
    if [ -n "$tdir" ] && [ -f "$tdir/out" ]; then
      echo "== $mode target log ==" >&2
      cat "$tdir/out" "$tdir/err" >&2 || true
    fi
  fi
}
stop_peer() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=""
  fi
}
cleanup() {
  local status=$?
  stop_peer
  stop_target
  [ -z "$tdir" ] || rm -rf "$tdir"
  if [ -n "$log" ] && [ -f "$log" ]; then
    echo "== $mode peer log ==" >&2
    cat "$log" >&2 || true
    rm -f "$log"
  fi
  [ -z "$subject_dir" ] || rm -rf "$subject_dir"
  [ -z "$scratch_dir" ] || rm -rf "$scratch_dir"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# THE SUBJECT: ws_target is a test-only example of the plugin crate: the plugin test facade's stream target over
# this repo's own ws door, linked and as the cdylib core admits (BUSBAR_PLUGIN_CDYLIB, built without the test-only
# features), each image on its own loopback listener, echoing. No plane, no second plugin, never shipped.
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"; export CARGO_TARGET_DIR="$TARGET_DIR"
prepare_subject() { :; }

selftest() {
  echo "== parser selftest =="
  node "$PARSER" --selftest

  echo "== parser against captured fixture reports =="
  local tmp
  tmp="$(mktemp -d)"
  scratch_dir="$tmp"

  # A GOOD report, armed, must render pass.
  if ! node "$PARSER" --report "$FIXTURES/autobahn-report-good.json" --armed true --out "$tmp/good.json"; then
    echo "FAIL: the good fixture report was refused" >&2
    return 1
  fi
  local good_status
  good_status="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$tmp/good.json")"
  [ "$good_status" = "pass" ] || { echo "FAIL: good fixture rendered status=$good_status, want pass" >&2; return 1; }
  echo "  ok: good fixture -> status=pass"

  # A BAD report, armed, must render fail -- and the script must exit non-zero.
  if node "$PARSER" --report "$FIXTURES/autobahn-report-bad.json" --armed true --out "$tmp/bad.json"; then
    echo "FAIL: the bad fixture report was accepted (exit 0)" >&2
    return 1
  fi
  local bad_status
  bad_status="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$tmp/bad.json")"
  [ "$bad_status" = "fail" ] || { echo "FAIL: bad fixture rendered status=$bad_status, want fail" >&2; return 1; }
  echo "  ok: bad fixture -> status=fail"

  # UNARMED must never render pass, even over the good report -- the arm-state transition.
  node "$PARSER" --report "$FIXTURES/autobahn-report-good.json" --armed false --out "$tmp/unarmed.json" || true
  local unarmed_status
  unarmed_status="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$tmp/unarmed.json")"
  [ "$unarmed_status" = "not-run" ] || { echo "FAIL: unarmed run over a good report rendered status=$unarmed_status, want not-run" >&2; return 1; }
  echo "  ok: unarmed + good report -> status=not-run (NOT pass)"

  echo "== subject binary builds and reports ARMED =="
  local subject_rc=0
  subject_arm || subject_rc=$?
  rm -rf "$tmp"
  [ "$subject_rc" -eq 0 ] || return "$subject_rc"

  echo
  echo "ws-conformance selftest: all fixture and arm-state checks passed"
}

build_target() {
  # The dev profile: the suite library core admits is a debug build, and so is the linked twin.
  cargo build --locked -p busbar-transport-ws-plugin --lib --example ws_target
}

# Starts ws_target with $@ in the background, its stdin a FIFO held open here, and waits for its ready file.
# Sets tpid and tdir; $tdir/ready.json holds the addresses (or {"error": ..}).
start_target() {
  tdir="$(mktemp -d)"
  mkfifo "$tdir/stdin"
  "$TARGET_DIR/debug/examples/ws_target" --ready-file "$tdir/ready.json" "$@" <"$tdir/stdin" >"$tdir/out" 2>"$tdir/err" &
  tpid=$!
  exec 9>"$tdir/stdin"
  for _ in $(seq 1 300); do [ -s "$tdir/ready.json" ] && break; kill -0 "$tpid" 2>/dev/null || break; sleep 0.1; done
  [ -s "$tdir/ready.json" ] && ! jq -e '.error' "$tdir/ready.json" >/dev/null 2>&1
}

# The port image $1 listens on, from the ready file.
image_port() { jq -r --arg i "$1" '.images[$i].addr | split(":")[-1]' "$tdir/ready.json"; }

subject_arm() {
  prepare_subject || return 1
  if build_target; then
    if [ -x "$TARGET_DIR/debug/examples/ws_target" ]; then
      echo "  ok: ws_target built (ARMED)"
      return 0
    fi
  fi
  echo "  RED: ws_target did not build (NOT ARMED)" >&2
  return 1
}

run_autobahn() {
  # $1: agent name; $2: the port the server-under-test listens on; $3: output tag
  local agent="$1" port="$2" tag="$3"
  local outdir="$REPORTS_DIR/$tag"
  # This function is called in an `||` list, where Bash disables errexit. Refuse
  # an unwritable report destination before Autobahn enters its reactor.
  mkdir -p "$outdir" || return 1
  # The per-tag dir is reused across runs: a stale index.json must never be graded as this run's.
  rm -f "$outdir/index.json" || return 1
  local instrument=/opt/busbar-conformance/ws/bin/wstest
  if [ ! -x "$instrument" ]; then
    echo "Pinned offline Autobahn instrument is unavailable" >&2
    return 3
  fi
  local cfg
  cfg="$(mktemp)"
  sed -e "s|__AGENT__|$agent|" -e "s|__PORT__|$port|" -e "s|\"/reports\"|\"$outdir\"|" "$ROOT/config/fuzzingclient.json.tmpl" > "$cfg"
  local instrument_rc=0
  "$instrument" -m fuzzingclient -s "$cfg" || instrument_rc=$?
  rm -f "$cfg"
  return "$instrument_rc"
}

case "$mode" in
  --selftest) selftest ;;
  --subject-arm) subject_arm ;;
  --control)
    echo "$mode: Offline native mode (pinned Autobahn|Testsuite vs the ws-conformance-reference echo peer)." >&2
    # THE KNOWN PEER: ws-conformance-reference (subject/src/reference.rs), a strict RFC 6455 echo
    # server on the standard library alone: no busbar crate and no WebSocket library, so it shares
    # nothing with the framer the subject leg grades. Release, as the subject is built.
    prepare_subject
    cargo build --release --locked -p busbar-transport-ws-plugin --example ws_conformance_reference
    log="$(mktemp)"; "$TARGET_DIR/release/examples/ws_conformance_reference" >"$log" 2>&1 & pid=$!
    port=""
    for _ in $(seq 1 100); do port="$(sed -n 's/^REFERENCE_PORT=//p' "$log")"; [ -n "$port" ] && break; sleep 0.1; done
    [ -n "$port" ] || { echo "reference echo server never printed REFERENCE_PORT" >&2; exit 1; }
    rc=0; run_autobahn reference "$port" control || rc=$?
    stop_peer
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || exit "$rc"
    node "$PARSER" --report "$REPORTS_DIR/control/index.json" --armed true --commit "${GITHUB_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}" --out "$REPORTS_DIR/control/verdict.json"
    ;;
  --negative-control)
    echo "$mode: Offline native mode (pinned Autobahn|Testsuite vs the deliberately broken peer)." >&2
    log="$(mktemp)"; node "$ROOT/broken/broken-echo-server.mjs" >"$log" 2>&1 & pid=$!
    port=""
    for _ in $(seq 1 50); do port="$(sed -n 's/^BROKEN_PORT=//p' "$log")"; [ -n "$port" ] && break; sleep 0.1; done
    [ -n "$port" ] || { echo "broken echo server never printed BROKEN_PORT" >&2; exit 1; }
    rc=0; run_autobahn broken "$port" negative-control || rc=$?
    stop_peer
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || { echo "RED: Autobahn exited $rc -- the negative control did not run" >&2; exit "$rc"; }
    # This leg is proven correct when the SUITE catches the defect -- i.e. the parser must find
    # it RED over a report it could read. Autobahn exits 0 having produced a report; the defect
    # shows up IN the report. An absent report is the parser's UNREADABLE_REPORT (also red), which
    # proves nothing, so the report must exist and the verdict must say "fail".
    nc_report="$REPORTS_DIR/negative-control/index.json"
    nc_verdict="$REPORTS_DIR/negative-control/verdict.json"
    if [ ! -s "$nc_report" ]; then
      echo "RED: the negative control wrote no report ($nc_report) -- nothing was graded" >&2
      exit 1
    fi
    # A verdict left by an earlier run never stands for this one.
    rm -f "$nc_verdict"
    if node "$PARSER" --report "$nc_report" --armed true --out "$nc_verdict"; then
      echo "RED: the negative control was graded green -- the suite failed to catch a deliberately broken peer" >&2
      exit 1
    fi
    nc_status="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$nc_verdict" 2>/dev/null || true)"
    if [ "$nc_status" != "fail" ]; then
      echo "RED: the negative control's verdict status is '$nc_status', want fail -- not a graded failure" >&2
      exit 1
    fi
    if ! node "$ROOT/bin/negative-control.mjs" "$nc_report"; then
      echo "RED: the report did not catch the broken peer's echo corruption" >&2
      exit 1
    fi
    echo "ok: the negative control was correctly graded red"
    ;;
  --subject)
    echo "$mode: Offline native mode (pinned Autobahn|Testsuite vs ws_target, both images at once)." >&2
    # THE DEV PROFILE (SDK-SAFE-TEST-HOST 11.5): the door under test is the debug build core's dispatcher
    # admits, under the production watchdog. Each image is served on its own listener and judged by its own
    # Autobahn process, in parallel (fuzzingclient serves its configured servers one after another, so one
    # process with two servers would double the wall time). The suite passes only if both images do.
    prepare_subject
    build_target
    armed=false
    start_target --images both && armed=true
    rc=0; rc_linked=0; rc_cdylib=0
    started=$SECONDS
    if [ "$armed" = "true" ]; then
      run_autobahn busbar-linked "$(image_port linked)" subject-linked & pl=$!
      run_autobahn busbar-cdylib "$(image_port cdylib)" subject-cdylib & pc=$!
      wait "$pl" || rc_linked=$?
      wait "$pc" || rc_cdylib=$?
      echo "ws: subject leg took $((SECONDS - started))s (full case set, both images, dev profile)" >&2
    fi
    stop_target
    for r in "$rc_linked" "$rc_cdylib"; do [ "$r" -eq 3 ] && exit 3; done
    [ "$rc_linked" -eq 0 ] && [ "$rc_cdylib" -eq 0 ] || { echo "RED: Autobahn exited linked=$rc_linked cdylib=$rc_cdylib -- the subject run did not complete" >&2; exit 1; }
    # What the target judged while it served (a SHORT or FAULT answer, a plugin thread gone, a message over the bound).
    [ "$target_rc" -eq 0 ] || { echo "RED: ws_target judged its own run failed (exit $target_rc); see its log above" >&2; rc=1; }
    mkdir -p "$REPORTS_DIR/subject"
    commit="${GITHUB_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}"
    for image in linked cdylib; do
      node "$PARSER" --report "$REPORTS_DIR/subject-$image/index.json" --armed "$armed" --commit "$commit" --out "$REPORTS_DIR/subject-$image/verdict.json" || rc=1
    done
    # The aggregate verdict ws.sh reads: pass only when both images pass.
    both=pass
    for image in linked cdylib; do
      [ "$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$REPORTS_DIR/subject-$image/verdict.json" 2>/dev/null || echo none)" = pass ] || both=fail
    done
    [ "$armed" = "true" ] || both=not-run
    printf '{"status":"%s"}\n' "$both" > "$REPORTS_DIR/subject/verdict.json"
    exit "$rc"
    ;;
  --mutant)
    echo "$mode: Offline native mode (pinned Autobahn|Testsuite vs ws_target --images linked --mutant)." >&2
    # THE TARGET'S OWN NEGATIVE CONTROL (SDK-SAFE-TEST-HOST 11.6): the linked door with one wire byte of its
    # first EMIT flipped. The suite must report failures; if it passes, it cannot fail because of the
    # plugin and the subject leg proves nothing. (--mutant replaces the linked image only, hence --images linked.)
    prepare_subject
    build_target
    start_target --images linked --mutant || { echo "RED: ws_target --mutant did not start" >&2; exit 1; }
    rc=0
    run_autobahn busbar-mutant "$(image_port linked)" mutant || rc=$?
    stop_target
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || { echo "RED: Autobahn exited $rc -- the mutant run did not complete" >&2; exit "$rc"; }
    m_report="$REPORTS_DIR/mutant/index.json"
    m_verdict="$REPORTS_DIR/mutant/verdict.json"
    if [ ! -s "$m_report" ]; then
      echo "RED: the mutant run wrote no report ($m_report) -- nothing was graded" >&2
      exit 1
    fi
    rm -f "$m_verdict"
    if node "$PARSER" --report "$m_report" --armed true --out "$m_verdict"; then
      echo "RED: the mutant was graded green -- the suite failed to catch a corrupted echo" >&2
      exit 1
    fi
    m_status="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).status)" "$m_verdict" 2>/dev/null || true)"
    if [ "$m_status" != "fail" ]; then
      echo "RED: the mutant's verdict status is '$m_status', want fail -- not a graded failure" >&2
      exit 1
    fi
    echo "ok: the mutant was correctly graded red"
    ;;
  *)
    echo "usage: run.sh [--selftest|--subject-arm|--control|--negative-control|--subject|--mutant]" >&2
    exit 2
    ;;
esac
