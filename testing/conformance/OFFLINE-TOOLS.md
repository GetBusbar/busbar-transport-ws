# ws conformance instrument

Autobahn|Testsuite 25.10.1 runs from its own published image, `crossbario/autobahn-testsuite` at
`sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074` (core's
`testing/fleet-fixtures/service-images.tsv` row `autobahn`). The conformance job stages it once with
busbar-release `ci/instruments/ws-stage.sh` (the `ws` row of `ci/instruments.tsv`): the image is pulled through
mirror.gcr.io by that digest, saved to `/opt/busbar-conformance/ws/autobahn-testsuite.tar.gz` with its image id in
`image-id`, described by `ws-inputs.json`, and restored from the job cache after that. No stager code lives in this
repository and nothing here builds anything.

`testing/ws-conformance/scripts/run.sh` loads that image and runs `wstest` from it on the job's loopback: the
fuzzingclient against each leg's peer, and the testee server for the control and negative-control legs. The
negative control's relay is busybox at the digest busbar-release's CI pins. Reports are judged by
`testing/ws-conformance/bin/judge.sh` (jq). Docker, jq and curl are on the runner. A missing instrument fails the
suite; it never skips.
