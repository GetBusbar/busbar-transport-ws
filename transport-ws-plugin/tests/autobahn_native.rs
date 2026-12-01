// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ws` row's instrument is the NATIVE Autobahn|Testsuite bundle busbar-release's ws stager writes
//! (`/opt/busbar-conformance/ws`: a relocatable `wstest` entrypoint over its private PyPy, and `instrument-id`,
//! the sha256 of its `runtime.json`), not a Docker image id and tarball (P8: every leg of the plugin job 251894
//! reported "instrument unavailable" because run.sh still looked for `image-id` and `autobahn-testsuite.tar.gz`).
//!
//! `testing/ws-conformance/scripts/run.sh --instrument` resolves the instrument every leg uses and prints its id;
//! an absent or incomplete bundle is exit 3 (instrument unavailable, which the row turns into `fail`, never a
//! skip). `BUSBAR_WS_BUNDLE` points the harness at a fixture bundle here; CI leaves it at the staged path.
//! The case set is Autobahn's own: the fuzzingclient spec is every case, no exclusion.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn scratch(test: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("ws-autobahn-native-{test}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// A bundle in the stager's native layout: an executable `wstest` answering `-a` as 25.10.1 does, and `instrument-id`.
fn native_bundle(dir: &Path) -> PathBuf {
    let bundle = dir.join("ws");
    fs::create_dir_all(&bundle).expect("bundle");
    let wstest = bundle.join("wstest");
    fs::write(
        &wstest,
        "#!/bin/sh\n[ \"$1\" = -a ] && { echo 'AutobahnTestSuite 25.10.1'; exit 0; }\nexit 9\n",
    )
    .expect("wstest");
    fs::set_permissions(&wstest, fs::Permissions::from_mode(0o755)).expect("chmod");
    fs::write(
        bundle.join("instrument-id"),
        "4f8a0c1d2e3b4a5968778695a4b3c2d1e0f1a2b3c4d5e6f708192a3b4c5d6e7f\n",
    )
    .expect("instrument-id");
    bundle
}

fn instrument(bundle: &Path, reports: &Path) -> Output {
    Command::new("bash")
        .arg(root().join("testing/ws-conformance/scripts/run.sh"))
        .arg("--instrument")
        .env("BUSBAR_WS_BUNDLE", bundle)
        .env("WS_REPORTS_DIR", reports)
        .output()
        .expect("bash run.sh")
}

#[test]
fn the_staged_native_bundle_is_the_instrument_with_no_docker_image() {
    let dir = scratch("native");
    let bundle = native_bundle(&dir);
    let out = instrument(&bundle, &dir.join("reports"));
    assert!(
        out.status.success(),
        "the native bundle was not accepted as the instrument (exit {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "sha256:4f8a0c1d2e3b4a5968778695a4b3c2d1e0f1a2b3c4d5e6f708192a3b4c5d6e7f"
    );
    assert!(!bundle.join("image-id").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_or_incomplete_bundle_is_instrument_unavailable() {
    let dir = scratch("missing");
    let out = instrument(&dir.join("absent"), &dir.join("reports"));
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bundle = native_bundle(&dir);
    fs::remove_file(bundle.join("instrument-id")).expect("rm");
    let out = instrument(&bundle, &dir.join("reports"));
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let bundle = native_bundle(&dir);
    fs::set_permissions(bundle.join("wstest"), fs::Permissions::from_mode(0o644)).expect("chmod");
    let out = instrument(&bundle, &dir.join("reports"));
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_fuzzingclient_spec_is_every_case_with_no_exclusion() {
    let spec =
        fs::read_to_string(root().join("testing/ws-conformance/config/fuzzingclient.json.tmpl"))
            .expect("template");
    let compact: String = spec.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(compact.contains("\"cases\":[\"*\"]"), "{spec}");
    assert!(compact.contains("\"exclude-cases\":[]"), "{spec}");
    assert!(compact.contains("\"failByDrop\":false"), "{spec}");
}
