#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# Reads Autobahn|Testsuite's `index.json` (the fuzzingclient's per-agent, per-case summary) and decides
# pass/fail, then (optionally) writes a `verdict.json` in the `busbar.conformance.verdict/1` schema. Shell and
# jq only (BLD-6: no Python, Node or Go in the repository).
#
# THE RULE: any case whose `behavior` is not `OK` is RED, with two exceptions that are Autobahn's own grades:
# `INFORMATIONAL` (its "no verdict, informational only" cases), and `NON-STRICT`, its acceptable-but-not-strict grade
# (PM ruling, 1 Dec: our judge follows the suite's own grading). NON-STRICT is never a pass: it is reported by name in
# its own bucket (`non_strict`), never moves `ok`, and is listed in report.json and the gate row.
#
# `UNIMPLEMENTED` IS A THIRD BUCKET, NEITHER PASS NOR FAIL, on the permessage-deflate groups (12.*, 13.*) only.
# This suite's claim (busbar's `conformance/registry.toml`) is RFC 6455 alone; a peer that never negotiates RFC 7692
# is correctly scored `UNIMPLEMENTED` there. Those cases are judged, reported by name, and never move `ok`.
# `UNIMPLEMENTED` on any other case is a failure.
#
# FLOOR: an empty report (no agents, or any agent with zero cases) is RED. An unreadable report is RED.
#
# usage: judge.sh --report <index.json> [--armed true|false] [--commit sha] [--run-id id] [--evidence uri] [--out verdict.json]
#        judge.sh --caught <index.json> <agent>   exit 0 iff <agent> has a FAILED echo/UTF-8/message-size case (1.*, 6.*, 9.*)
#        judge.sh --selftest
set -uo pipefail

# The judgement, over the parsed report: {ok, total, failures: [...], unimplemented: [...], non_strict: [...]}.
JUDGE='
def deflate: (.case | (startswith("12.") or startswith("13.")));
def judge:
  (if type == "object" then . else {} end) as $r
  | [ $r | to_entries[] | .key as $a | (.value | if type == "object" then to_entries[] else empty end)
      | { agent: $a, case: .key, behavior: (.value.behavior // "MISSING"),
          duration: .value.duration, behaviorClose: .value.behaviorClose } ] as $all
  | ([ $r[] | (if type == "object" then length else 0 end) == 0 ] | any) as $empty_agent
  | [ $all[] | select(.behavior == "NON-STRICT") | {agent, case, behavior} ] as $nonstrict
  | [ $all[] | select(.behavior != "OK" and .behavior != "INFORMATIONAL" and .behavior != "NON-STRICT") ] as $bad
  | [ $bad[] | select(.behavior == "UNIMPLEMENTED" and deflate) | {agent, case, behavior} ] as $unimpl
  | [ $bad[] | select((.behavior == "UNIMPLEMENTED" and deflate) | not) ] as $fail
  | ($fail + (if ($r | length) == 0 or ($all | length) == 0 or $empty_agent
              then [{ agent: "(none)", case: "(none)", behavior: "EMPTY_REPORT" }] else [] end)) as $f
  | { ok: ($f | length == 0), total: ($all | length), failures: $f, unimplemented: $unimpl, non_strict: $nonstrict };
'

# decide <armed> <ok>: pass only when the run judged something AND the subject was armed.
decide() { if [ "$1" = true ] && [ "$2" = true ]; then echo pass; elif [ "$1" = true ]; then echo fail; else echo not-run; fi; }

# judged <file>: the judgement of a report file; an unreadable one is UNREADABLE_REPORT.
judged() {
  if jq -e 'type == "object"' "$1" >/dev/null 2>&1; then
    jq -c "$JUDGE judge" "$1"
  else
    echo "could not read/parse $1 as a report" >&2
    echo '{"ok":false,"total":0,"failures":[{"agent":"(none)","case":"(none)","behavior":"UNREADABLE_REPORT"}],"unimplemented":[]}'
  fi
}

report() {
  local file="" out="" armed=false commit="" run_id="" evidence=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --report) file="$2"; shift 2 ;;
      --out) out="$2"; shift 2 ;;
      --armed) armed="$2"; shift 2 ;;
      --commit) commit="$2"; shift 2 ;;
      --run-id) run_id="$2"; shift 2 ;;
      --evidence) evidence="$2"; shift 2 ;;
      *) echo "judge.sh: unknown argument $1" >&2; return 2 ;;
    esac
  done
  [ -n "$file" ] || { echo "usage: judge.sh --report <index.json> [--out verdict.json] [--armed true|false] [--commit sha] [--run-id id] [--evidence uri]" >&2; return 2; }
  [ "$armed" = true ] || armed=false
  local j ok status
  j="$(judged "$file")"
  ok="$(jq -r '.ok' <<<"$j")"
  status="$(decide "$armed" "$ok")"
  jq -r '"ws-conformance: \(.total) case(s) judged, \(.failures | length) failure(s), \(.unimplemented | length) unimplemented (not claimed), \(.non_strict | length) non-strict (Autobahn'"'"'s own grade, not a pass)"' <<<"$j"
  jq -r '.failures[:50][] | "  RED  \(.agent) :: \(.case) -> \(.behavior)" + (if .duration == null then "" else " (\(.duration) ms, close \(.behaviorClose // "?"))" end)' <<<"$j"
  jq -r '.unimplemented[:50][] | "  SKIP \(.agent) :: \(.case) -> \(.behavior) (extension not negotiated, not claimed by this suite)"' <<<"$j"
  jq -r '.non_strict[] | "  NON-STRICT \(.agent) :: \(.case) (Autobahn'"'"'s own acceptable grade: listed, not a pass, not a fail)"' <<<"$j"
  if [ -n "$out" ]; then
    jq -n --arg status "$status" --argjson armed "$armed" --arg commit "$commit" --arg run_id "$run_id" \
      --arg evidence "$evidence" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      '{schema: "busbar.conformance.verdict/1", suite: "ws", standard: "RFC 6455 WebSocket Protocol (Autobahn|Testsuite)",
        plan: "Autobahn|Testsuite fuzzingclient, full default case set", spec_version: "autobahn-testsuite 25.10.1",
        status: $status, armed: $armed, commit: (if $commit == "" then null else $commit end),
        run_id: (if $run_id == "" then null else $run_id end), evidence: (if $evidence == "" then null else $evidence end),
        generated_at: $at}' >"$out" || return 1
  fi
  [ "$status" = pass ]
}

# caught <file> <agent>: a recorded echo/UTF-8/message-size case of <agent> FAILED (an unrelated failure, or an
# unreadable report, does not prove that a negative leg caught its planted defect).
caught() {
  local j
  j="$(judged "$1")"
  jq -e --arg a "$2" '[.failures[] | select(.agent == $a and .behavior == "FAILED"
    and (.case | startswith("1.") or startswith("6.") or startswith("9.")))] | length > 0' <<<"$j" >/dev/null
}

selftest() {
  local checks=0 misses=0
  check() { # <holds 0|1> <ok message> <miss message>
    checks=$((checks + 1))
    if [ "$1" = 0 ]; then echo "  ok: $2"; else echo "  MISS: $3"; misses=$((misses + 1)); fi
  }
  j() { jq -c "$JUDGE judge" <<<"$1"; }
  holds() { jq -e "$2" <<<"$1" >/dev/null 2>&1; echo $?; }
  local good bad unimpl
  good="$(j '{"firefox":{"1.1.1":{"behavior":"OK"},"1.1.2":{"behavior":"INFORMATIONAL"}}}')"
  check "$(holds "$good" '.ok')" "an all-OK report is accepted" "an all-OK report was refused"
  bad="$(j '{"firefox":{"1.1.1":{"behavior":"OK"},"2.1.1":{"behavior":"FAILED"}}}')"
  check "$(holds "$bad" '.ok | not')" "a report containing FAILED is refused" "a report containing FAILED was accepted"
  unimpl="$(j '{"busbar":{"1.1.1":{"behavior":"OK"},"12.1.1":{"behavior":"UNIMPLEMENTED"}}}')"
  check "$(holds "$unimpl" '.ok')" "an UNIMPLEMENTED case does not fail the suite" "an UNIMPLEMENTED case failed the suite"
  check "$(holds "$unimpl" '(.unimplemented | length) == 1 and .unimplemented[0].case == "12.1.1"')" \
    "an UNIMPLEMENTED case is reported by name" "an UNIMPLEMENTED case was not reported in its own bucket"
  check "$(holds "$(j '{"firefox":{"1.1.1":{"behavior":"OK"},"3.1.1":{"behavior":"NON-STRICT"}}}')" '.ok and (.failures | length) == 0 and .non_strict == [{"agent":"firefox","case":"3.1.1","behavior":"NON-STRICT"}]')" \
    "a NON-STRICT case does not fail the suite and is listed by name" "a NON-STRICT case failed the suite or was not listed"
  check "$(holds "$(j '{"firefox":{"3.1.1":{"behavior":"NON-STRICT"},"5.1":{"behavior":"FAILED"}}}')" '(.ok | not) and (.non_strict | length) == 1')" \
    "a FAILED case still fails beside a NON-STRICT one" "a FAILED case beside a NON-STRICT one was accepted"
  check "$(holds "$(j '{}')" '.ok | not')" "an empty report is refused (FLOOR)" "an empty report (zero agents) was accepted -- FLOOR did not bite"
  check "$(holds "$(j '{"firefox":{}}')" '.ok | not')" "an agent with zero cases is refused (FLOOR)" "an agent with zero cases was accepted -- FLOOR did not bite"
  check "$(holds "$(j '{"a":{"1.1.1":{"behavior":"OK"}},"b":{}}')" '.ok | not')" \
    "a report with one zero-case agent is refused (FLOOR, per agent)" "a report with one zero-case agent was accepted -- FLOOR did not bite"
  check "$(holds "$(j '{"a":{"1.1.1":{"behavior":"UNIMPLEMENTED"},"2.1.1":{"behavior":"UNIMPLEMENTED"}}}')" '(.ok | not) and (.unimplemented | length) == 0')" \
    "UNIMPLEMENTED outside groups 12/13 is a failure" "UNIMPLEMENTED on core (non-12/13) cases was accepted"
  check "$(holds "$(j '{"a":{"13.7.18":{"behavior":"UNIMPLEMENTED"},"12.1.1":{"behavior":"UNIMPLEMENTED"},"1.1.1":{"behavior":"OK"}}}')" '.ok and (.unimplemented | length) == 2')" \
    "UNIMPLEMENTED on groups 12/13 stays in its own bucket" "UNIMPLEMENTED on groups 12/13 was not kept in its own bucket"
  local unarmed
  unarmed="$(decide false "$(jq -r .ok <<<"$good")")"
  [ "$unarmed" = not-run ]; check $? "an unarmed run over a good report is not-run, never pass" "an unarmed run over a good report decided status=$unarmed, want not-run"
  [ "$(decide true "$(jq -r .ok <<<"$good")")" = pass ] && [ "$(decide true "$(jq -r .ok <<<"$bad")")" = fail ]
  check $? "an armed run decides pass over a good report and fail over a bad one" "an armed run did not decide pass over a good report and fail over a bad one"
  # The negative-control check bites on a FAILED 1.*/6.*/9.* case of the named agent only.
  local t rc
  t="$(mktemp -d)"
  printf '%s' '{"broken":{"1.1.2":{"behavior":"FAILED"}}}' >"$t/caught.json"
  printf '%s' '{"broken":{"2.1.1":{"behavior":"FAILED"}},"other":{"1.1.2":{"behavior":"FAILED"}}}' >"$t/missed.json"
  caught "$t/caught.json" broken; rc=$?
  check "$rc" "a FAILED echo case of the broken peer counts as caught" "a FAILED echo case of the broken peer was not counted as caught"
  caught "$t/missed.json" broken; [ $? -ne 0 ]
  check $? "an unrelated or other agent's failure is not counted as caught" "an unrelated or other agent's failure was counted as caught"
  printf 'not json' >"$t/unreadable.json"
  report --report "$t/unreadable.json" --armed true >/dev/null 2>&1; [ $? -ne 0 ]
  check $? "an unreadable report is refused" "an unreadable report was accepted"
  rm -rf "$t"
  if [ "$misses" -ne 0 ]; then echo "$misses selftest fixture(s) did not behave as declared" >&2; return 1; fi
  echo "selftest: $checks fixture(s) passed"
}

case "${1:-}" in
  --selftest) selftest ;;
  --caught) [ $# -eq 3 ] || { echo "usage: judge.sh --caught <index.json> <agent>" >&2; exit 2; }; caught "$2" "$3" ;;
  --report|--out|--armed|--commit|--run-id|--evidence) report "$@" ;;
  *) echo "usage: judge.sh --selftest | --caught <index.json> <agent> | --report <index.json> [...]" >&2; exit 2 ;;
esac
