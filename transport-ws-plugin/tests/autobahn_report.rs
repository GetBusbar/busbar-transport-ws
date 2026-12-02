// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `testing/ws-conformance/bin/report.sh` aggregates Autobahn `index.json` fixtures
//! into `busbar.conformance.report/1`, and that `scripts/run.sh` keeps its bounded commands in the
//! supervised process group.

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
    // Only the admitted drop-in index counts; 12.*/13.* UNIMPLEMENTED and INFORMATIONAL are skipped.
    assert_eq!(jq(&r, ".passed"), "7");
    assert_eq!(jq(&r, ".failed"), "0");
    assert_eq!(jq(&r, ".skipped"), "5");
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
    // Non-12.*/13.* UNIMPLEMENTED counts as failed; NON-STRICT stays in total without passing or failing.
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
    let dir = reports("control-rc", &ALL);
    let r = run_report(&dir, "1", "0");
    assert_eq!(jq(&r, ".controls.control"), "fail");
    let _ = fs::remove_dir_all(&dir);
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
    assert_eq!(jq(&r, ".passed"), "2");
    assert_eq!(jq(&r, ".failed"), "4");
    assert_eq!(jq(&r, ".skipped"), "1");
    assert_eq!(jq(&r, ".non_strict | length"), "0");
    assert_eq!(jq(&r, ".total"), "6");
    let _ = fs::remove_dir_all(&dir);
}

/// Without `--foreground`, `timeout` leaves the process group the suite supervisor signals.
#[test]
fn bounded_harness_commands_stay_in_the_supervised_process_group() {
    let script = root().join("testing/ws-conformance/scripts/run.sh");
    let text = fs::read_to_string(script).expect("run.sh");
    let mut seen = 0;
    for line in text.lines() {
        if line.trim_start().starts_with('#') || !line.contains("timeout ") {
            continue;
        }
        seen += 1;
        assert!(line.contains("timeout --foreground "), "{line}");
    }
    assert!(seen > 0, "run.sh bounds no command");
}

#[test]
fn mutant_leg_state_reflects_index_and_mutant_rc() {
    let run_with_mutant = |dir: &Path, mutant_rc: Option<&str>| -> PathBuf {
        let out = dir.join("report.json");
        let mut cmd = Command::new("bash");
        cmd.arg(root().join("testing/ws-conformance/bin/report.sh"))
            .arg("--reports")
            .arg(dir.join("reports"))
            .arg("--out")
            .arg(&out)
            .args(["--control-rc", "0", "--negative-rc", "0"])
            .args(["--instrument-id", "sha256:feedface"]);
        if let Some(rc) = mutant_rc {
            cmd.args(["--mutant-rc", rc]);
        }
        let status = cmd.status().expect("bash report.sh");
        assert!(status.success(), "report.sh exited {status}");
        out
    };

    let dir = reports("mutant-absent", &ALL);
    let r = run_with_mutant(&dir, Some("0"));
    assert_eq!(jq(&r, ".controls.mutant"), "not-run");
    let _ = fs::remove_dir_all(&dir);

    let mut with_mutant = ALL.to_vec();
    with_mutant.push(("mutant-signed-drop-in", "negative-control.json"));
    let dir = reports("mutant-present", &with_mutant);
    let r = run_with_mutant(&dir, Some("0"));
    assert_eq!(jq(&r, ".controls.mutant"), "graded-red");
    let r = run_with_mutant(&dir, Some("1"));
    assert_eq!(jq(&r, ".controls.mutant"), "not-red");
    let r = run_with_mutant(&dir, None);
    assert_eq!(jq(&r, ".controls.mutant"), "not-run");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ws_conformance_judge_selftest_passes() {
    let status = Command::new("bash")
        .arg(root().join("testing/ws-conformance/scripts/run.sh"))
        .arg("--selftest")
        .status()
        .expect("bash run.sh --selftest");
    assert!(status.success(), "run.sh --selftest exited {status}");
}
