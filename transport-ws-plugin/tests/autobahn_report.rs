// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ws` row's `report.json` (busbar.conformance.report/1), counted from Autobahn|Testsuite's own `index.json`.
//!
//! The fixtures under `testing/ws-conformance/fixtures/index-25.10.1/` have the shape of the `index.json`
//! wstest 25.10.1 writes per fuzzingclient run (`{agent: {case: {behavior, behaviorClose, duration,
//! remoteCloseCode, reportfile}}}`). `testing/ws-conformance/bin/report.sh` turns a reports directory
//! (`control`, `negative-control`, `subject-linked`, `subject-signed-drop-in`, each holding an `index.json`)
//! into the report. The tests read the result with `jq`, the same tool the harness itself is written in.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn fixture(name: &str) -> PathBuf {
    root()
        .join("testing/ws-conformance/fixtures/index-25.10.1")
        .join(name)
}

/// A scratch reports directory laid out as `run.sh` writes it: `<leg>/index.json` from each `(leg, fixture)`.
fn reports(test: &str, legs: &[(&str, &str)]) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("ws-autobahn-report-{test}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for (leg, file) in legs {
        let d = dir.join("reports").join(leg);
        fs::create_dir_all(&d).expect("leg dir");
        fs::copy(fixture(file), d.join("index.json")).expect("fixture");
    }
    fs::create_dir_all(dir.join("reports")).expect("reports dir");
    dir
}

const ALL: [(&str, &str); 4] = [
    ("control", "control.json"),
    ("negative-control", "negative-control.json"),
    ("subject-linked", "subject-linked.json"),
    ("subject-signed-drop-in", "subject-signed-drop-in.json"),
];

/// Run `report.sh` over `<dir>/reports`; return the `report.json` it wrote, as a path.
fn run_report(dir: &Path, control_rc: &str, negative_rc: &str) -> PathBuf {
    let out = dir.join("report.json");
    let status = Command::new("bash")
        .arg(root().join("testing/ws-conformance/bin/report.sh"))
        .arg("--reports")
        .arg(dir.join("reports"))
        .arg("--out")
        .arg(&out)
        .args(["--control-rc", control_rc, "--negative-rc", negative_rc])
        .args(["--instrument-id", "sha256:feedface"])
        .status()
        .expect("bash report.sh");
    assert!(status.success(), "report.sh exited {status}");
    out
}

fn jq(file: &Path, expr: &str) -> String {
    let out = Command::new("jq")
        .args(["-r", expr])
        .arg(file)
        .output()
        .expect("jq must be on PATH: the ws harness is shell and jq");
    assert!(
        out.status.success(),
        "jq {expr}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_string()
}

#[test]
fn counts_come_from_the_admitted_subject_without_counting_a_stale_linked_index() {
    let dir = reports("clean", &ALL);
    let r = run_report(&dir, "0", "0");
    assert_eq!(jq(&r, ".schema"), "busbar.conformance.report/1");
    assert_eq!(jq(&r, ".suite.name"), "autobahn-testsuite");
    assert_eq!(jq(&r, ".suite.version"), "25.10.1");
    assert_eq!(jq(&r, ".suite.commit"), "6ed6f43");
    assert_eq!(jq(&r, ".suite.instrument_id"), "sha256:feedface");
    assert_eq!(jq(&r, ".kind"), "conformance");
    assert_eq!(jq(&r, ".origin"), "third-party");
    // Only the admitted image counts, even with a stale linked index present: 7 OK; 7.1.6, 9.1.1 INFORMATIONAL and 12.1.1, 12.1.2, 13.1.1 UNIMPLEMENTED are skipped.
    assert_eq!(jq(&r, ".passed"), "7");
    assert_eq!(jq(&r, ".failed"), "0");
    assert_eq!(jq(&r, ".skipped"), "5");
    // total is the cases Autobahn graded pass or fail: the gate passes a row only when passed == total.
    assert_eq!(jq(&r, ".total"), "7");
    assert_eq!(jq(&r, ".non_strict | length"), "0");
    assert_eq!(jq(&r, ".controls.control"), "pass");
    assert_eq!(jq(&r, ".controls.negative_control"), "graded-red");
    assert_eq!(jq(&r, ".controls.baseline"), "null");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_strict_is_listed_by_case_and_failed_and_unimplemented_outside_deflate_are_failed() {
    let dir = reports(
        "bad",
        &[
            ("control", "control.json"),
            ("negative-control", "negative-control.json"),
            ("subject-linked", "subject-linked.json"),
            ("subject-signed-drop-in", "subject-signed-drop-in-bad.json"),
        ],
    );
    let r = run_report(&dir, "0", "0");
    // The stale linked index is ignored. Drop-in: 1.1.1 and 6.1.1 passed; 5.1 FAILED and 5.2 UNIMPLEMENTED (not a
    // 12.*/13.* case) failed; 12.1.1 skipped. 3.1 is Autobahn's own NON-STRICT grade (PM ruling, 1 Dec): listed by
    // case in `non_strict`, part of `total`, never passed and never failed.
    assert_eq!(jq(&r, ".passed"), "2");
    assert_eq!(jq(&r, ".failed"), "2");
    assert_eq!(jq(&r, ".non_strict | join(\",\")"), "3.1");
    assert_eq!(jq(&r, ".skipped"), "1");
    assert_eq!(jq(&r, ".total"), "5");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_leg_with_no_index_is_not_run_and_counts_nothing() {
    let dir = reports("empty", &[]);
    let r = run_report(&dir, "1", "1");
    assert_eq!(jq(&r, ".total"), "0");
    assert_eq!(jq(&r, ".passed"), "0");
    assert_eq!(jq(&r, ".controls.control"), "not-run");
    assert_eq!(jq(&r, ".controls.negative_control"), "not-run");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_control_that_exited_red_or_graded_a_failure_does_not_hold() {
    // The control leg exited non-zero.
    let dir = reports("control-rc", &ALL);
    let r = run_report(&dir, "1", "0");
    assert_eq!(jq(&r, ".controls.control"), "fail");
    let _ = fs::remove_dir_all(&dir);
    // The control's own index carries a failure although the leg exited 0: the index decides.
    let dir = reports(
        "control-index",
        &[
            ("control", "negative-control.json"),
            ("negative-control", "negative-control.json"),
        ],
    );
    let r = run_report(&dir, "0", "0");
    assert_eq!(jq(&r, ".controls.control"), "fail");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_negative_control_the_suite_did_not_catch_is_not_red() {
    // An all-OK index for the broken peer: nothing was graded red.
    let dir = reports(
        "negative-ok",
        &[
            ("control", "control.json"),
            ("negative-control", "control.json"),
        ],
    );
    let r = run_report(&dir, "0", "0");
    assert_eq!(jq(&r, ".controls.negative_control"), "not-red");
    let _ = fs::remove_dir_all(&dir);
    // The leg itself reported it did not catch the corruption.
    let dir = reports("negative-rc", &ALL);
    let r = run_report(&dir, "0", "1");
    assert_eq!(jq(&r, ".controls.negative_control"), "not-red");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn explicit_close_failures_count_as_failed_while_failed_by_client_and_deflate_stay_non_failing() {
    let dir = std::env::temp_dir().join(format!(
        "ws-autobahn-report-close-outcomes-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    for (leg, file) in [
        ("control", "control.json"),
        ("negative-control", "negative-control.json"),
    ] {
        let d = dir.join("reports").join(leg);
        fs::create_dir_all(&d).expect("leg dir");
        fs::copy(fixture(file), d.join("index.json")).expect("fixture");
    }
    let subject = dir.join("reports").join("subject-signed-drop-in");
    fs::create_dir_all(&subject).expect("subject dir");
    fs::write(
        subject.join("index.json"),
        r#"{
  "busbar": {
    "1.1.1": {"behavior": "OK", "behaviorClose": "OK"},
    "1.1.2": {"behavior": "OK", "behaviorClose": "FAILED BY CLIENT"},
    "7.1.1": {"behavior": "OK", "behaviorClose": "FAILED"},
    "7.1.2": {"behavior": "INFORMATIONAL", "behaviorClose": "UNCLEAN"},
    "7.1.3": {"behavior": "NON-STRICT", "behaviorClose": "WRONG CODE"},
    "12.1.1": {"behavior": "UNIMPLEMENTED", "behaviorClose": "UNIMPLEMENTED"},
    "12.1.2": {"behavior": "UNIMPLEMENTED", "behaviorClose": "FAILED"}
  }
}"#,
    )
    .expect("subject index");
    let r = run_report(&dir, "0", "0");
    // 1.1.1 and 1.1.2 pass; 12.1.1 stays skipped; 7.1.1/7.1.2/7.1.3/12.1.2 fail via behaviorClose.
    assert_eq!(jq(&r, ".passed"), "2");
    assert_eq!(jq(&r, ".failed"), "4");
    assert_eq!(jq(&r, ".skipped"), "1");
    assert_eq!(jq(&r, ".non_strict | length"), "0");
    assert_eq!(jq(&r, ".total"), "6");
    let _ = fs::remove_dir_all(&dir);
}
