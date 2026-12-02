# ws conformance instrument

Autobahn|Testsuite 25.10.1 runs natively. The conformance job stages it with busbar-release
`conformance/instruments/ws-stage.sh` (the `ws` row of `conformance/instruments.tsv`): PyPy 2.7 v7.3.20 and OpenSSL
1.1.1w by sha256, then every distribution the published image `crossbario/autobahn-testsuite` at
`sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074` installed (`ws-autobahn.lock`, one PyPI file
each, pinned by sha256), installed offline. The bundle at `/opt/busbar-conformance/ws` holds a relocatable `wstest`
entrypoint over that private PyPy and `instrument-id` (the sha256 of its `runtime.json`), described by
`ws-inputs.json`, and is restored from the job cache after that. No stager code lives in this repository and
nothing here builds the instrument.

`testing/ws-conformance/scripts/run.sh` runs that `wstest` on the job's loopback: the fuzzingclient against each
leg's peer with Autobahn's own case set (`cases ["*"]`, no exclusion), and the testee server for the control and
negative-control legs. `run.sh --instrument` prints the instrument id the legs use, or exits 3 when the bundle is
missing or incomplete. The negative control's relay is busybox at the digest busbar-release's CI pins, from the
job's docker (the relay only, never the instrument). Reports are judged by `testing/ws-conformance/bin/judge.sh`
(jq; Autobahn's own NON-STRICT grade is listed by case, never a pass and never a failure). A missing instrument fails the suite; it never skips.
