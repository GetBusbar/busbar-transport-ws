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
        .args(["--suite-commit", "sha256:feedface"])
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
fn counts_come_from_the_two_subject_indexes_with_deflate_cases_skipped() {
    let dir = reports("clean", &ALL);
    let r = run_report(&dir, "0", "0");
    assert_eq!(jq(&r, ".schema"), "busbar.conformance.report/1");
    assert_eq!(jq(&r, ".suite.name"), "autobahn-testsuite");
    assert_eq!(jq(&r, ".suite.version"), "25.10.1");
    assert_eq!(jq(&r, ".suite.commit"), "sha256:feedface");
    // Per image: 7 OK; 7.1.6, 9.1.1 INFORMATIONAL and 12.1.1, 12.1.2, 13.1.1 UNIMPLEMENTED are skipped.
    assert_eq!(jq(&r, ".passed"), "14");
    assert_eq!(jq(&r, ".failed"), "0");
    assert_eq!(jq(&r, ".skipped"), "10");
    // total is the cases Autobahn graded pass or fail: the gate passes a row only when passed == total.
    assert_eq!(jq(&r, ".total"), "14");
    assert_eq!(jq(&r, ".controls.control"), "pass");
    assert_eq!(jq(&r, ".controls.negative_control"), "graded-red");
    assert_eq!(jq(&r, ".controls.baseline"), "null");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_strict_failed_and_unimplemented_outside_deflate_are_failed_never_passed() {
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
    // linked: 7 passed, 5 skipped. drop-in: 1.1.1 and 6.1.1 passed; 3.1 NON-STRICT, 5.1 FAILED and
    // 5.2 UNIMPLEMENTED (not a 12.*/13.* case) failed; 12.1.1 skipped.
    assert_eq!(jq(&r, ".passed"), "9");
    assert_eq!(jq(&r, ".failed"), "3");
    assert_eq!(jq(&r, ".skipped"), "6");
    assert_eq!(jq(&r, ".total"), "12");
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
