#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# WebSocket conformance through the SDK native host target: kernel not present.
# The independent Autobahn reference and corrupting relay remain separate controls.
# --subject runs the production-admitted signed drop-in (the engine target has no other image); --mutant runs it with real echo corruption.
# Every leg uses the complete pinned Autobahn case set. Nothing in this script builds code.
# Autobahn runs NATIVELY from the bundle busbar-release's ws stager writes (wstest over its private PyPy; no Docker image);
# --instrument prints the instrument id every leg uses, or exits 3 when the bundle is unavailable. The negative control's
# corrupting relay (not the instrument) is busybox from the job's docker, by digest.
# Required CI inputs: BUSBAR_WS_NATIVE_TARGET (native_ws_target example), BUSBAR_CONFORMANCE_SELF_PACK, BUSBAR_PLUGIN_CDYLIB (the library ws-target admits),
# BUSBAR_PLUGIN_CDYLIB_SHA256 (the sha256 of BUSBAR_PLUGIN_CDYLIB; not an independent build), and BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY.
# The binary admits signed bytes with production trust, then drives the same bounded native TransportPort
# as the engine target. Missing inputs, crashes, missing mutations and failed joined shutdown are failures.
# SCOPE: busbar's ws transport does not negotiate RFC 7692 permessage-deflate, so Autobahn scores every case in
# groups 12/13 `UNIMPLEMENTED` against it, correctly. The judge counts that as its own outcome (see bin/judge.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
JUDGE="$ROOT/bin/judge.sh"
FIXTURES="$ROOT/fixtures"
REPORTS_DIR="${WS_REPORTS_DIR:-${CONFORMANCE_OUT:-${TMPDIR:-/tmp}/ws-conformance}/reports}"
# The native Autobahn instrument busbar-release's ws stager writes: a relocatable wstest over its private PyPy, and
# instrument-id (the sha256 of its runtime.json). BUSBAR_WS_BUNDLE points at a fixture bundle in tests only.
BUNDLE="${BUSBAR_WS_BUNDLE:-/opt/busbar-conformance/ws}"
# The relay of the negative control: busybox, by the digest busbar-release's CI already pins.
BUSYBOX=mirror.gcr.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
ECHO_PATH=/ws-echo
# Loopback ports on the job's one-use VM (the containers share the host network).
CONTROL_PORT=19101
BROKEN_ECHO_PORT=19102
BROKEN_PORT=19103
SUBJECT_ADDR=""
COMMIT="${CI_COMMIT_SHA:-${GITHUB_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}}"

mode="${1:---selftest}"
tag="${mode#--}"
containers=()
pids=()
core_pid=""
work=""
AUTOBAHN=""

stop_core() {
  local rc=0 n
  if [ -n "$core_pid" ]; then
    touch "$work/stop"
    for n in $(seq 1 200); do
      kill -0 "$core_pid" 2>/dev/null || break
      sleep 0.05
    done
    if kill -0 "$core_pid" 2>/dev/null; then
      echo 'RED: native target did not join its threads on shutdown' >&2
      kill -KILL "$core_pid" 2>/dev/null || true
      rc=1
    fi
    wait "$core_pid" || rc=1
    core_pid=""
  fi
  if [ -n "$work" ]; then
    mkdir -p "$REPORTS_DIR/$tag"
    [ ! -f "$work/native.log" ] || cp "$work/native.log" "$REPORTS_DIR/$tag/native.log"
    [ ! -f "$work/native.json" ] || cp "$work/native.json" "$REPORTS_DIR/$tag/native.json"
  fi
  return "$rc"
}
cleanup() {
  local status=$?
  local c
  [ ${#containers[@]} -eq 0 ] || mkdir -p "$REPORTS_DIR/$tag" || true
  for c in "${containers[@]+"${containers[@]}"}"; do
    docker logs "$c" >"$REPORTS_DIR/$tag/$c.log" 2>&1 || true
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  for c in "${pids[@]+"${pids[@]}"}"; do
    kill "$c" 2>/dev/null || true
    wait "$c" 2>/dev/null || true
  done
  stop_core || true
  [ -z "$work" ] || rm -rf "$work"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# autobahn_image: the pinned native Autobahn instrument (the staged bundle's wstest and instrument-id). Sets
# AUTOBAHN to sha256:<instrument-id>. Returns 3 when the instrument is unavailable: no bundle, no executable
# wstest, or no 64-hex instrument-id. No Docker image is involved.
autobahn_image() {
  [ -z "$AUTOBAHN" ] || return 0
  local id=""
  [ ! -f "$BUNDLE/instrument-id" ] || id="$(tr -d '[:space:]' <"$BUNDLE/instrument-id")"
  if [ ! -x "$BUNDLE/wstest" ] || [ ! -f "$BUNDLE/wstest" ] || ! [[ "$id" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Pinned offline Autobahn instrument is unavailable ($BUNDLE/wstest, $BUNDLE/instrument-id)" >&2
    return 3
  fi
  AUTOBAHN="sha256:$id"
}

# autobahn <name> <args...>: a background native wstest on the loopback, as this user; its log lands in the leg's
# reports, and cleanup stops it.
autobahn() {
  local name="$1"
  shift
  mkdir -p "$REPORTS_DIR/$tag"
  (cd "$REPORTS_DIR/$tag" && HOME="$REPORTS_DIR/$tag" exec "$BUNDLE/wstest" "$@") >"$REPORTS_DIR/$tag/$name.log" 2>&1 &
  pids+=("$!")
}

# ws_answers <port> <path>: a WebSocket upgrade there is answered 101.
ws_answers() {
  { curl -sS -N --http1.1 -m 2 -D - -o /dev/null \
      -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
      -H "Sec-WebSocket-Key: $(printf 'busbar-ws-probe1' | base64)" "http://127.0.0.1:$1$2" 2>/dev/null || true; } \
    | head -n 1 | grep -q '^HTTP/1\.1 101'
}

# wait_ws <port> <path> [pid]: up to 30 s for an upgrade to be answered (while pid, when given, lives).
wait_ws() {
  local _
  for _ in $(seq 1 300); do
    ws_answers "$1" "$2" && return 0
    [ -z "${3:-}" ] || kill -0 "$3" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

# run_autobahn <agent> <url> <tag>: the fuzzingclient, full default case set, report at $REPORTS_DIR/<tag>.
run_autobahn() {
  local agent="$1" url="$2" out="$REPORTS_DIR/$3" cfg rc=0
  # Called in an `||` list, where Bash disables errexit: refuse an unwritable destination up front, and never
  # grade a stale index.json as this run's.
  mkdir -p "$out" || return 1
  out="$(cd "$out" && pwd)" || return 1
  rm -f "$out/index.json" || return 1
  autobahn_image || return 3
  cfg="$(mktemp -d)"
  # Only the agent, the URL and where the reports go are filled in; the case set is the template's (every case).
  sed -e "s|__AGENT__|$agent|" -e "s|__URL__|$url|" -e "s|__OUTDIR__|$out|" "$ROOT/config/fuzzingclient.json.tmpl" >"$cfg/fuzzingclient.json"
  (cd "$cfg" && HOME="$cfg" timeout --foreground 7250 "$BUNDLE/wstest" -m fuzzingclient -s "$cfg/fuzzingclient.json") || rc=$?
  rm -rf "$cfg"
  return "$rc"
}

# graded_red <tag> <agent> <what>: the leg's report exists and the judge grades it fail.
graded_red() {
  local report="$REPORTS_DIR/$1/index.json" verdict="$REPORTS_DIR/$1/verdict.json" status
  if [ ! -s "$report" ]; then
    echo "RED: the $3 run wrote no report ($report) -- nothing was graded" >&2
    return 1
  fi
  # A verdict left by an earlier run never stands for this one.
  rm -f "$verdict"
  if bash "$JUDGE" --report "$report" --armed true --out "$verdict"; then
    echo "RED: the $3 was graded green -- the suite failed to catch it" >&2
    return 1
  fi
  status="$(jq -r '.status' "$verdict" 2>/dev/null || true)"
  if [ "$status" != fail ]; then
    echo "RED: the $3's verdict status is '$status', want fail -- not a graded failure" >&2
    return 1
  fi
}

# boot_core <image> <normal|mutant>: numeric ready address appears only after admission/open/listen.
boot_core() {
  local why="" v n
  mkdir -p "$REPORTS_DIR/$tag"
  for v in BUSBAR_WS_NATIVE_TARGET BUSBAR_CONFORMANCE_SELF_PACK BUSBAR_PLUGIN_CDYLIB; do
    [ -n "$why" ] || [ -f "${!v:-}" ] || why="$v names no file"
  done
  [ -n "$why" ] || [ -x "${BUSBAR_WS_NATIVE_TARGET:-}" ] || why="BUSBAR_WS_NATIVE_TARGET is not executable"
  [ -n "$why" ] || [ -n "${BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY:-}" ] || why="missing harness public key"
  [ -n "$why" ] || [[ "${BUSBAR_PLUGIN_CDYLIB_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || why="missing expected library SHA256"
  if [ -n "$why" ]; then printf '%s\n' "$why" >"$REPORTS_DIR/$tag/reason"; echo "RED: $why" >&2; return 1; fi
  work="$(mktemp -d)"
  "$BUSBAR_WS_NATIVE_TARGET" "$1" "$work/ready" "$work/stop" "$work/native.json" "$2" >"$work/native.log" 2>&1 &
  core_pid=$!
  for n in $(seq 1 600); do
    [ ! -s "$work/ready" ] || break
    kill -0 "$core_pid" 2>/dev/null || break
    sleep 0.05
  done
  SUBJECT_ADDR="$(cat "$work/ready" 2>/dev/null || true)"
  if ! [[ "$SUBJECT_ADDR" =~ ^127\.0\.0\.1:[0-9]+$ ]] || ! kill -0 "$core_pid" 2>/dev/null; then
    echo "native target failed before ready (see native.log)" >"$REPORTS_DIR/$tag/reason"
    return 1
  fi
  jq -n --arg scope 'host target; kernel not present' --arg image "$1" --arg commit "$COMMIT" \
    --arg core "${BUSBAR_PIN:-}" --arg sdk_ref "$(awk '{print $1; exit}' "$REPO_ROOT/.busbar-ref")" --arg instrument "$AUTOBAHN" \
    --arg fixture "$(sha256sum <"$BUSBAR_WS_NATIVE_TARGET" | cut -d' ' -f1)" \
    --arg package "$(sha256sum <"$BUSBAR_CONFORMANCE_SELF_PACK" | cut -d' ' -f1)" \
    --arg library "$BUSBAR_PLUGIN_CDYLIB_SHA256" \
    '{scope:$scope,image:$image,commit:$commit,core:(if $core == "" then null else $core end),sdk_ref:$sdk_ref,instrument:$instrument,fixture_sha256:$fixture,package_sha256:$package,expected_library_sha256:$library}' \
    >"$REPORTS_DIR/$tag/inputs.json"
}

process_fixture_contract() {
  local tmp file rc=0
  [ -x "${BUSBAR_WS_NATIVE_TARGET:-}" ] || return 1
  tmp="$(mktemp -d)"
  for file in ready stop report; do
    printf 'stale\n' >"$tmp/$file"
    if timeout --foreground 5 "$BUSBAR_WS_NATIVE_TARGET" signed-drop-in "$tmp/ready" "$tmp/stop" "$tmp/report" normal >"$tmp/log" 2>&1; then
      rc=1
    fi
    grep -Fq 'must be fresh paths' "$tmp/log" || rc=1
    grep -Fxq 'stale' "$tmp/$file" || rc=1
    rm -f "$tmp/ready" "$tmp/stop" "$tmp/report"
  done
  rm -rf "$tmp"
  return "$rc"
}

native_matrix() {
  local mode="$1" image agent armed ab_rc host_rc judge_rc rc=0 out started
  autobahn_image || return $?
  process_fixture_contract || rc=1
  for image in signed-drop-in; do
    tag="$mode-$image"
    out="$REPORTS_DIR/$tag"
    agent="busbar-$tag"
    armed=false; ab_rc=1; host_rc=1; judge_rc=1
    started=$SECONDS
    if boot_core "$image" "$([ "$mode" = mutant ] && echo mutant || echo normal)"; then
      armed=true
      ab_rc=0
      run_autobahn "$agent" "ws://$SUBJECT_ADDR$ECHO_PATH" "$tag" || ab_rc=$?
      # The process must still be live after the full case set and must finish by joining every owner.
      if kill -0 "$core_pid" 2>/dev/null; then
        host_rc=0
      fi
    fi
    stop_core || host_rc=1
    jq -e --arg image "$image" --arg digest "${BUSBAR_PLUGIN_CDYLIB_SHA256:-}" \
      '.joined == true and .clean == true and .first_failure == null and .image == $image
       and .subject == "host target; kernel not present" and .canonical_name == "busbar-transport-ws"
       and .connections > 0 and .library_sha256 == $digest' \
      "$out/native.json" >/dev/null 2>&1 || host_rc=1
    if [ "$mode" = mutant ]; then
      if [ "$armed" = true ] && graded_red "$tag" "$agent" mutant \
        && bash "$JUDGE" --caught "$out/index.json" "$agent" \
        && jq -e '.mutations > 0' "$out/native.json" >/dev/null; then judge_rc=0; fi
    else
      judge_rc=0
      bash "$JUDGE" --report "$out/index.json" --armed "$armed" --commit "$COMMIT" --out "$out/verdict.json" || judge_rc=$?
    fi
    jq -n --argjson autobahn "$ab_rc" --argjson host "$host_rc" --argjson judge "$judge_rc" \
      '{autobahn_exit:$autobahn,host_exit:$host,judge_exit:$judge}' >"$out/exits.json"
    [ ! -f "$out/index.json" ] || sha256sum "$out/index.json" >"$out/report.sha256"
    [ "$ab_rc" -eq 0 ] && [ "$host_rc" -eq 0 ] && [ "$judge_rc" -eq 0 ] || rc=1
    echo "ws: $tag took $((SECONDS - started))s (full case set), autobahn=$ab_rc host=$host_rc judge=$judge_rc" >&2
    [ -z "$work" ] || rm -rf "$work"
    work=""
  done
  tag="$mode"
  mkdir -p "$REPORTS_DIR/$tag"
  jq -n --arg mode "$mode" --argjson rc "$rc" \
    '{suite:"ws",subject:"host target; kernel not present",mode:$mode,images:["signed-drop-in"],status:(if $rc == 0 then "pass" else "fail" end),armed:true}' \
    >"$REPORTS_DIR/$tag/verdict.json"
  return "$rc"
}

selftest() {
  echo "== judge selftest =="
  bash "$JUDGE" --selftest
  echo "== judge against captured fixture reports =="
  local tmp status
  tmp="$(mktemp -d)"
  work="$tmp"
  # The captured excerpt alone is incomplete. Fill the rest of the pinned cases for a passing run.
  if bash "$JUDGE" --report "$FIXTURES/autobahn-report-good.json" --armed true; then
    echo "FAIL: a partial case set passed" >&2; return 1
  fi
  jq -L "$ROOT/config" 'include "cases-25.10.1";
    (case_ids | map({key:., value:{behavior:"OK"}}) | from_entries) as $all
    | map_values($all + .)' "$FIXTURES/autobahn-report-good.json" >"$tmp/full.json"
  jq 'map_values(map_values({behavior:"INFORMATIONAL"}))' "$tmp/full.json" >"$tmp/skipped.json"
  if bash "$JUDGE" --report "$tmp/skipped.json" --armed true; then
    echo "FAIL: a full but ungraded report passed" >&2; return 1
  fi
  jq 'map_values(del(."1.1.1") + {"99.1":{behavior:"OK"}})' "$tmp/full.json" >"$tmp/swapped.json"
  if bash "$JUDGE" --report "$tmp/swapped.json" --armed true; then
    echo "FAIL: an unexpected case replaced a required case" >&2; return 1
  fi
  bash "$JUDGE" --report "$tmp/full.json" --armed true --out "$tmp/good.json" \
    || { echo "FAIL: the good fixture report was refused" >&2; return 1; }
  status="$(jq -r .status "$tmp/good.json")"
  [ "$status" = pass ] || { echo "FAIL: good fixture rendered status=$status, want pass" >&2; return 1; }
  echo "  ok: good fixture -> status=pass"
  # A BAD report, armed, must render fail -- and the judge must exit non-zero.
  if bash "$JUDGE" --report "$FIXTURES/autobahn-report-bad.json" --armed true --out "$tmp/bad.json"; then
    echo "FAIL: the bad fixture report was accepted (exit 0)" >&2
    return 1
  fi
  status="$(jq -r .status "$tmp/bad.json")"
  [ "$status" = fail ] || { echo "FAIL: bad fixture rendered status=$status, want fail" >&2; return 1; }
  echo "  ok: bad fixture -> status=fail"
  # UNARMED must never render pass, even over the good report -- the arm-state transition.
  bash "$JUDGE" --report "$tmp/full.json" --armed false --out "$tmp/unarmed.json" || true
  status="$(jq -r .status "$tmp/unarmed.json")"
  [ "$status" = not-run ] || { echo "FAIL: unarmed run over a good report rendered status=$status, want not-run" >&2; return 1; }
  echo "  ok: unarmed + good report -> status=not-run (NOT pass)"
  echo
  echo "ws-conformance selftest: all fixture and arm-state checks passed"
}

case "$mode" in
  --selftest) selftest ;;
  --instrument) autobahn_image || exit $?; printf '%s\n' "$AUTOBAHN" ;;
  --control)
    echo "$mode: pinned Autobahn|Testsuite vs Autobahn's own testee server (known-good third-party peer)." >&2
    autobahn_image || exit $?
    autobahn "ws-conf-$$-control" -m testeeserver -w "ws://127.0.0.1:$CONTROL_PORT"
    wait_ws "$CONTROL_PORT" / || { echo "the control testee server never answered an upgrade" >&2; exit 1; }
    rc=0; run_autobahn autobahn-testee "ws://127.0.0.1:$CONTROL_PORT" control || rc=$?
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || exit "$rc"
    bash "$JUDGE" --report "$REPORTS_DIR/control/index.json" --armed true --commit "$COMMIT" --out "$REPORTS_DIR/control/verdict.json"
    ;;
  --negative-control)
    echo "$mode: pinned Autobahn|Testsuite vs the deliberately broken peer (testee server behind a corrupting relay)." >&2
    autobahn_image || exit $?
    autobahn "ws-conf-$$-broken-echo" -m testeeserver -w "ws://127.0.0.1:$BROKEN_ECHO_PORT"
    wait_ws "$BROKEN_ECHO_PORT" / || { echo "the broken peer backend echo server never answered an upgrade" >&2; exit 1; }
    docker run -d --rm --network host -u "$(id -u):$(id -g)" --name "ws-conf-$$-broken" "$BUSYBOX" \
      tcpsvd 127.0.0.1 "$BROKEN_PORT" sh -c "nc 127.0.0.1 $BROKEN_ECHO_PORT | tr '*' '#'" >/dev/null
    containers+=("ws-conf-$$-broken")
    wait_ws "$BROKEN_PORT" / || { echo "the broken peer never answered an upgrade" >&2; exit 1; }
    rc=0; run_autobahn broken "ws://127.0.0.1:$BROKEN_PORT" negative-control || rc=$?
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || { echo "RED: Autobahn exited $rc -- the negative control did not run" >&2; exit "$rc"; }
    # This leg is proven correct when the SUITE catches the defect: the judge must find it RED over a report it
    # could read, and the report must show the corrupted echo, not merely some unrelated failure.
    graded_red negative-control broken "negative control" || exit 1
    if ! bash "$JUDGE" --caught "$REPORTS_DIR/negative-control/index.json" broken; then
      echo "RED: the report did not catch the broken peer's echo corruption" >&2
      exit 1
    fi
    echo "ok: the negative control was correctly graded red"
    ;;
  --subject) native_matrix subject ;;
  --mutant) native_matrix mutant ;;
  *)
    echo "usage: run.sh [--selftest|--instrument|--control|--negative-control|--subject|--mutant]" >&2
    exit 2
    ;;
esac
