#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# WebSocket conformance harness driver: Autobahn|Testsuite against busbar's ws transport as core runs it: core's
# published binary at .busbar-ref with this repository's packaged cdylib dropped in, following the same
# control-always + subject-armed-or-red shape as the other protocol suites, plus the subject's own negative
# control (--mutant).
#
# NOTHING HERE BUILDS ANYTHING (busbar-transport-ws #11): no cargo, no core build, no Python, no Node (BLD-6).
# Autobahn runs from its own published image, pinned by digest and cached as the ws instrument (busbar-release
# ci/instruments.tsv `ws`, ci/instruments/ws-stage.sh): /opt/busbar-conformance/ws/{autobahn-testsuite.tar.gz,
# image-id}. Reports are judged by bin/judge.sh (jq). Docker, jq and curl are on the runner.
#
# MODES
#   --selftest          the judge's own fixtures and the captured reports (no live protocol evaluation)
#   --control           Autobahn's fuzzingclient against Autobahn's own testee server (`wstest -m testeeserver`, the
#                       reference implementation, from the same pinned image): a known-good third-party peer that
#                       shares nothing with busbar
#   --negative-control  Autobahn against a deliberately broken peer: the same testee server behind a relay (busybox
#                       tcpsvd + nc, pinned by digest) that rewrites every `*` byte the server sends into `#`, so the
#                       echo of Autobahn's `*`-filled payloads comes back corrupted; MUST be RED, and the report must
#                       show a FAILED echo/UTF-8/message-size case (1.*, 6.*, 9.*) of the broken peer
#   --subject           Autobahn against core (the harness build) with this repository's harness-signed pack, the
#                       http transport and the memory store dropped in, over core's harness ws echo route; ARMED OR RED
#   --mutant            the same boot over the echo route's mutant (one byte of the first echoed message flipped);
#                       the suite MUST report failures, or the subject proves nothing
#
# THE SUBJECT'S INPUTS (exported by busbar-release ci/conformance.yml): BUSBAR_TEST_HARNESS_BIN and
# BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY (core's test-harness build at .busbar-ref and this job's throwaway key),
# BUSBAR_CONFORMANCE_SELF_PACK (this repository's suite library, packed and harness-signed),
# BUSBAR_CONFORMANCE_PACK_BUSBAR_TRANSPORT_HTTP and BUSBAR_CONFORMANCE_PACK_BUSBAR_STORE_MEMORY
# (testing/conformance/plugins). Any one missing is a FAILURE that names it.
#
# THE CORE FIXTURE IT NEEDS (core ask, busbar-transport-ws #11): with BUSBAR_TEST_HARNESS_WS_ECHO=<path> in its
# environment, the harness build serves an unauthenticated WebSocket upgrade route at <path> whose session echoes
# every message back unchanged (text stays text, binary stays binary, Autobahn's 16 MiB messages included), and at
# <path>-mutant the same with one byte of the first echoed message flipped. It needs core to serve MIN-3 transports
# on its listener (W2-SW-TRANSPORT). Until core at .busbar-ref has both, the subject and mutant legs are RED and say
# why.
#
# SCOPE: busbar's ws transport does not negotiate RFC 7692 permessage-deflate, so Autobahn scores every case in
# groups 12/13 `UNIMPLEMENTED` against it, correctly. The judge counts that as its own outcome (see bin/judge.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/../.." && pwd)"
JUDGE="$ROOT/bin/judge.sh"
FIXTURES="$ROOT/fixtures"
REPORTS_DIR="${WS_REPORTS_DIR:-${CONFORMANCE_OUT:-${TMPDIR:-/tmp}/ws-conformance}/reports}"
BUNDLE=/opt/busbar-conformance/ws
# The relay of the negative control: busybox, by the digest busbar-release's CI already pins.
BUSYBOX=mirror.gcr.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
ECHO_PATH=/ws-echo
# Loopback ports on the job's one-use VM (the containers share the host network).
CONTROL_PORT=19101
BROKEN_ECHO_PORT=19102
BROKEN_PORT=19103
CORE_PORT=19104
COMMIT="${CI_COMMIT_SHA:-${GITHUB_SHA:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local)}}"

mode="${1:---selftest}"
tag="${mode#--}"
containers=()
core_pid=""
work=""
AUTOBAHN=""

stop_core() {
  if [ -n "$core_pid" ]; then
    kill "$core_pid" 2>/dev/null || true
    wait "$core_pid" 2>/dev/null || true
    core_pid=""
  fi
  if [ -n "$work" ] && [ -f "$work/busbar.log" ]; then
    mkdir -p "$REPORTS_DIR/$tag" && cp "$work/busbar.log" "$REPORTS_DIR/$tag/busbar.log" || true
    echo "== $mode core log (tail) ==" >&2
    tail -n 60 "$work/busbar.log" >&2 || true
  fi
}
cleanup() {
  local status=$?
  local c
  [ ${#containers[@]} -eq 0 ] || mkdir -p "$REPORTS_DIR/$tag" || true
  for c in "${containers[@]+"${containers[@]}"}"; do
    docker logs "$c" >"$REPORTS_DIR/$tag/$c.log" 2>&1 || true
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  stop_core
  [ -z "$work" ] || rm -rf "$work"
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# autobahn_image: the pinned Autobahn image, loaded from the instrument bundle once. Sets AUTOBAHN to its id.
# Returns 3 when the instrument is unavailable.
autobahn_image() {
  [ -z "$AUTOBAHN" ] || return 0
  if [ ! -f "$BUNDLE/image-id" ] || [ ! -f "$BUNDLE/autobahn-testsuite.tar.gz" ] || ! command -v docker >/dev/null 2>&1; then
    echo "Pinned offline Autobahn instrument is unavailable ($BUNDLE/image-id, $BUNDLE/autobahn-testsuite.tar.gz, docker)" >&2
    return 3
  fi
  local id
  id="$(cat "$BUNDLE/image-id")"
  docker image inspect "$id" >/dev/null 2>&1 || docker load -q -i "$BUNDLE/autobahn-testsuite.tar.gz" >/dev/null || true
  if ! docker image inspect "$id" >/dev/null 2>&1; then
    echo "Pinned offline Autobahn instrument is unavailable: the bundle did not load as image $id" >&2
    return 3
  fi
  AUTOBAHN="$id"
}

# autobahn <name> <args...>: a detached wstest from the pinned image on the host network, as this user.
autobahn() {
  local name="$1"
  shift
  docker run -d --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp --name "$name" --entrypoint wstest "$AUTOBAHN" "$@" >/dev/null
  containers+=("$name")
}

# ws_answers <port> <path>: a WebSocket upgrade there is answered 101.
ws_answers() {
  { curl -sS -N --http1.1 -m 2 -D - -o /dev/null \
      -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
      -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "http://127.0.0.1:$1$2" 2>/dev/null || true; } \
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
  rm -f "$out/index.json" || return 1
  autobahn_image || return 3
  cfg="$(mktemp -d)"
  sed -e "s|__AGENT__|$agent|" -e "s|__URL__|$url|" "$ROOT/config/fuzzingclient.json.tmpl" >"$cfg/fuzzingclient.json"
  chmod -R a+rX "$cfg"
  docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$cfg:/config:ro" -v "$out:/reports" \
    --entrypoint wstest "$AUTOBAHN" -m fuzzingclient -s /config/fuzzingclient.json || rc=$?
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

# boot_core: the subject host. Sets core_pid and work; returns 1 with the reason in $REPORTS_DIR/$tag/reason.
boot_core() {
  local why="" v
  mkdir -p "$REPORTS_DIR/$tag"
  for v in BUSBAR_TEST_HARNESS_BIN BUSBAR_CONFORMANCE_SELF_PACK BUSBAR_CONFORMANCE_PACK_BUSBAR_TRANSPORT_HTTP BUSBAR_CONFORMANCE_PACK_BUSBAR_STORE_MEMORY; do
    [ -n "$why" ] || [ -f "${!v:-}" ] || why="$v names no file (busbar-release ci/conformance.yml exports it; see its log and ci-reports/conformance-plugins.json)"
  done
  [ -n "$why" ] || [ -n "${BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY:-}" ] \
    || why="BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY is empty (ci/conformance.yml exports the job key's public half beside BUSBAR_TEST_HARNESS_BIN)"
  if [ -n "$why" ]; then printf '%s\n' "$why" >"$REPORTS_DIR/$tag/reason"; echo "RED: $why" >&2; return 1; fi
  work="$(mktemp -d)"
  mkdir -p "$work/plugins"
  cp "$BUSBAR_CONFORMANCE_SELF_PACK" "$BUSBAR_CONFORMANCE_PACK_BUSBAR_TRANSPORT_HTTP" "$BUSBAR_CONFORMANCE_PACK_BUSBAR_STORE_MEMORY" "$work/plugins/"
  cat >"$work/config.yaml" <<EOF
listen: "127.0.0.1:$CORE_PORT"
store: { module: memory }
plugins:
  enabled: true
  dir: $work/plugins
EOF
  echo "subject: core harness build $(sha256sum <"$BUSBAR_TEST_HARNESS_BIN" | cut -c1-16) + $(basename "$BUSBAR_CONFORMANCE_SELF_PACK") $(sha256sum <"$BUSBAR_CONFORMANCE_SELF_PACK" | cut -c1-16)" >&2
  (cd "$work" && BUSBAR_CONFIG="$work/config.yaml" BUSBAR_STATE_FILE="" BUSBAR_TEST_HARNESS_WS_ECHO="$ECHO_PATH" \
    exec "$BUSBAR_TEST_HARNESS_BIN") >"$work/busbar.log" 2>&1 &
  core_pid=$!
  if ! wait_ws "$CORE_PORT" "$ECHO_PATH" "$core_pid"; then
    if kill -0 "$core_pid" 2>/dev/null; then
      why="core at .busbar-ref answers no WebSocket upgrade on its harness echo route $ECHO_PATH (core ask, #11: the BUSBAR_TEST_HARNESS_WS_ECHO fixture, over MIN-3 transports served on the listener, W2-SW-TRANSPORT)"
    else
      why="core at .busbar-ref exited before serving (see busbar.log)"
    fi
    printf '%s\n' "$why" >"$REPORTS_DIR/$tag/reason"
    echo "RED: $why" >&2
    return 1
  fi
}

selftest() {
  echo "== judge selftest =="
  bash "$JUDGE" --selftest
  echo "== judge against captured fixture reports =="
  local tmp status
  tmp="$(mktemp -d)"
  work="$tmp"
  # A GOOD report, armed, must render pass.
  bash "$JUDGE" --report "$FIXTURES/autobahn-report-good.json" --armed true --out "$tmp/good.json" \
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
  bash "$JUDGE" --report "$FIXTURES/autobahn-report-good.json" --armed false --out "$tmp/unarmed.json" || true
  status="$(jq -r .status "$tmp/unarmed.json")"
  [ "$status" = not-run ] || { echo "FAIL: unarmed run over a good report rendered status=$status, want not-run" >&2; return 1; }
  echo "  ok: unarmed + good report -> status=not-run (NOT pass)"
  echo
  echo "ws-conformance selftest: all fixture and arm-state checks passed"
}

case "$mode" in
  --selftest) selftest ;;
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
  --subject)
    echo "$mode: pinned Autobahn|Testsuite vs core (harness build) with this repository's pack, on $ECHO_PATH." >&2
    autobahn_image || exit $?
    armed=false
    boot_core && armed=true
    rc=0; ab_rc=0
    started=$SECONDS
    if [ "$armed" = true ]; then
      run_autobahn busbar "ws://127.0.0.1:$CORE_PORT$ECHO_PATH" subject || ab_rc=$?
      echo "ws: subject leg took $((SECONDS - started))s (full case set)" >&2
      # The host must still be serving after the run: a crash under the suite is a failure whatever the report says.
      if ! kill -0 "$core_pid" 2>/dev/null; then
        echo "RED: core exited during the run; see busbar.log" >&2
        echo "core exited during the Autobahn run (see busbar.log)" >"$REPORTS_DIR/subject/reason"
        rc=1
      fi
      [ "$ab_rc" -eq 3 ] && exit 3
      [ "$ab_rc" -eq 0 ] || { echo "RED: Autobahn exited $ab_rc -- the subject run did not complete" >&2; rc=1; }
    fi
    stop_core
    mkdir -p "$REPORTS_DIR/subject"
    bash "$JUDGE" --report "$REPORTS_DIR/subject/index.json" --armed "$armed" --commit "$COMMIT" --out "$REPORTS_DIR/subject/verdict.json" || rc=1
    exit "$rc"
    ;;
  --mutant)
    echo "$mode: pinned Autobahn|Testsuite vs core's harness echo route mutant ($ECHO_PATH-mutant)." >&2
    # THE SUBJECT'S OWN NEGATIVE CONTROL: the same host, the same pack, with one byte of the first echoed message
    # flipped. The suite must report failures; if it passes, the subject leg proves nothing.
    autobahn_image || exit $?
    boot_core || { echo "RED: the mutant's host did not start" >&2; exit 1; }
    wait_ws "$CORE_PORT" "$ECHO_PATH-mutant" "$core_pid" || {
      echo "core at .busbar-ref answers no WebSocket upgrade on $ECHO_PATH-mutant (core ask, #11)" | tee "$REPORTS_DIR/mutant/reason" >&2
      exit 1
    }
    rc=0
    run_autobahn busbar-mutant "ws://127.0.0.1:$CORE_PORT$ECHO_PATH-mutant" mutant || rc=$?
    stop_core
    [ "$rc" -eq 3 ] && exit 3
    [ "$rc" -eq 0 ] || { echo "RED: Autobahn exited $rc -- the mutant run did not complete" >&2; exit "$rc"; }
    graded_red mutant busbar-mutant mutant || exit 1
    echo "ok: the mutant was correctly graded red"
    ;;
  *)
    echo "usage: run.sh [--selftest|--control|--negative-control|--subject|--mutant]" >&2
    exit 2
    ;;
esac
