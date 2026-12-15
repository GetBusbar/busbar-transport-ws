#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Writes the `ws` row's $CONFORMANCE_OUT/report.json (busbar.conformance.report/1) from Autobahn|Testsuite's OWN
# `index.json` files (the fuzzingclient's per-agent, per-case summary), never from a harness tally. Shell and jq only.
#
# usage: report.sh --reports <dir> --out <report.json> --control-rc <n> --negative-rc <n> [--mutant-rc <n>] [--instrument-id <id>]
#   <dir>/control/index.json                  the control leg (Autobahn's testee server, a known-good peer)
#   <dir>/negative-control/index.json         the same server behind a corrupting relay
#   <dir>/subject-signed-drop-in/index.json   the subject (the one admitted signed drop-in image)
#   --control-rc / --negative-rc              the exit codes of run.sh --control / --negative-control
#
# THE MAPPING, one Autobahn case (`behavior` + `behaviorClose`) to exactly one bucket:
#   behaviorClose FAILED / UNCLEAN / WRONG CODE
#                                           failed    explicit close failure takes precedence over primary grade
#                                                     (preference-only `FAILED BY CLIENT` is not a failure)
#   OK                                      passed
#   INFORMATIONAL                           skipped   Autobahn's own "no verdict" outcome; neither pass nor fail
#   UNIMPLEMENTED on 12.* / 13.*            skipped   permessage-deflate (RFC 7692): this transport negotiates no
#                                                     extension (transport-ws handshake.rs, README), so Autobahn
#                                                     correctly scores those cases UNIMPLEMENTED. Never passed.
#   NON-STRICT                              non_strict Autobahn's own grade, acceptable but not strict (PM ruling, 1 Dec):
#                                                     listed by case id in `non_strict`, part of `total`, never
#                                                     passed and never failed; the gate lists it and does not fail on it
#   FAILED                                  failed
#   UNIMPLEMENTED on any other case         failed
#   anything else (or no behavior)          failed
# No case is dropped: the set of cases is whatever Autobahn's `cases` / `exclude-cases` (config/fuzzingclient.json.tmpl,
# the only skip mechanism; exclude-cases is empty) put in the index.
# `total` is passed + failed + the NON-STRICT cases: the cases Autobahn graded. The gate passes a row only when passed +
# NON-STRICT == total with no failure, so skipped cases are reported in `skipped` and never in `total`; they are never
# counted as passed.
# The subject counts are the one signed-drop-in index (the engine target has no other image). A leg with no index counts nothing.
#
# suite.commit is the upstream revision (vcs-ref 6ed6f43 of the pinned 25.10.1 reference image); suite.instrument_id is
# our staged instrument id (the sha256 of its runtime.json), its own field.

# CONTROLS (health only; they never change the subject verdict):
#   control           pass when the leg exited 0 and its index is non-empty with no failed case; fail otherwise;
#                     not-run with no index.
#   negative_control  graded-red when the leg exited 0 and its index has a FAILED echo/UTF-8/message-size case
#                     (1.*, 6.*, 9.*), the corruption the relay plants; not-red otherwise; not-run with no index.
#   baseline          null: the control is held to "no failed case", there is no baseline file.
set -uo pipefail

reports="" out="" crc="" nrc="" mrc="" iid=""
while [ $# -gt 0 ]; do
  case "$1" in
    --reports) reports="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --control-rc) crc="$2"; shift 2 ;;
    --negative-rc) nrc="$2"; shift 2 ;;
    --mutant-rc) mrc="$2"; shift 2 ;;
    --instrument-id) iid="$2"; shift 2 ;;
    *) echo "report.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
{ [ -n "$reports" ] && [ -n "$out" ] && [ -n "$crc" ] && [ -n "$nrc" ]; } \
  || { echo "usage: report.sh --reports <dir> --out <report.json> --control-rc <n> --negative-rc <n> [--mutant-rc <n>] [--instrument-id <id>]" >&2; exit 2; }

# bucket: the cases of an index as {case, behavior, bucket}; an unreadable index has none.
BUCKETS='
def deflate: (startswith("12.") or startswith("13."));
def failed_close: (. == "FAILED" or . == "UNCLEAN" or . == "WRONG CODE");
def bucket($case; $b; $close):
  if ($close | failed_close) then "failed"
  elif $b == "OK" then "passed"
  elif $b == "NON-STRICT" then "non_strict"
  elif $b == "INFORMATIONAL" then "skipped"
  elif $b == "UNIMPLEMENTED" and ($case | deflate) then "skipped"
  else "failed" end;
def cases:
  if type == "object" then
    [ to_entries[] | .key as $agent | (.value | if type == "object" then to_entries[] else empty end)
      | { agent: $agent, case: .key, behavior: (.value.behavior // "MISSING"),
          bucket: bucket(.key; (.value.behavior // "MISSING"); .value.behaviorClose) } ]
  else [] end;
'

# counts <index.json>...: {passed, failed, skipped, non_strict: [case ids]} over every given index that exists.
counts() {
  local f files=()
  local none='{"passed":0,"failed":0,"skipped":0,"non_strict":[]}'
  for f in "$@"; do [ -s "$f" ] && files+=("$f"); done
  [ ${#files[@]} -gt 0 ] || { echo "$none"; return; }
  jq -s -c "$BUCKETS"'
    [ .[] | cases[] ] as $all
    | { passed: ([$all[] | select(.bucket == "passed")] | length),
        failed: ([$all[] | select(.bucket == "failed")] | length),
        skipped: ([$all[] | select(.bucket == "skipped")] | length),
        non_strict: [$all[] | select(.bucket == "non_strict") | .case] }' "${files[@]}" 2>/dev/null \
    || echo "$none"
}

# control_state <rc> <index>: pass | fail | not-run
control_state() {
  [ -s "$2" ] || { echo not-run; return; }
  if [ "$1" = 0 ] && jq -e "$BUCKETS"'cases as $c | ($c | length) > 0 and ([$c[] | select(.bucket == "failed")] | length) == 0' "$2" >/dev/null 2>&1; then
    echo pass
  else
    echo fail
  fi
}

# negative_state <rc> <index>: graded-red | not-red | not-run
negative_state() {
  [ -s "$2" ] || { echo not-run; return; }
  if [ "$1" = 0 ] && jq -e "$BUCKETS"'[ cases[] | select(.behavior == "FAILED" and (.case | startswith("1.") or startswith("6.") or startswith("9."))) ] | length > 0' "$2" >/dev/null 2>&1; then
    echo graded-red
  else
    echo not-red
  fi
}

c="$(counts "$reports/subject-signed-drop-in/index.json")"
cstate="$(control_state "$crc" "$reports/control/index.json")"
nstate="$(negative_state "$nrc" "$reports/negative-control/index.json")"
# mutant (the subject's corrupting-echo leg, a negative control: health only, ruling #39.2): graded-red when run.sh --mutant exited 0
# (it proved the corruption was caught), not-red otherwise, not-run with no index or no exit code.
if [ -s "$reports/mutant-signed-drop-in/index.json" ] && [ -n "$mrc" ]; then
  if [ "$mrc" = 0 ]; then mstate=graded-red; else mstate=not-red; fi
else mstate=not-run; fi

jq -n --argjson c "$c" --arg iid "$iid" --arg control "$cstate" --arg negative "$nstate" --arg mutant "$mstate" \
  '{schema: "busbar.conformance.report/1", kind: "conformance", origin: "third-party",
    suite: {name: "autobahn-testsuite", version: "25.10.1", commit: "6ed6f43", instrument_id: $iid},
    passed: $c.passed, total: ($c.passed + $c.failed + ($c.non_strict | length)), failed: $c.failed, skipped: $c.skipped,
    non_strict: $c.non_strict,
    controls: {control: $control, negative_control: $negative, mutant: $mutant, baseline: null}}' >"$out"
