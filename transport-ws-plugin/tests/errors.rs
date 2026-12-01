// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ERRORS (PLUGIN-ERROR-CODES): `docs/diagnostics.json` held against the plugin's declared D_ERRORS, and
//! against the number its refusals carry.

use busbar_transport_ws::ERRORS;
use serde::Deserialize;

/// The stamp name: the logic crate's package name (`plugin!` takes it from `CARGO_PKG_NAME`).
const STAMP: &str = "busbar-transport-ws";

#[derive(Deserialize)]
struct Entry {
    code: String,
    number: u16,
    plugin: String,
    retired: bool,
}

#[test]
fn diagnostics_json_matches_the_declared_error_numbers() {
    let file: Vec<Entry> = sonic_rs::from_slice(include_bytes!("../../docs/diagnostics.json"))
        .expect("docs/diagnostics.json is well-formed");
    for e in &file {
        assert_eq!(e.plugin, STAMP, "every entry names this plugin");
        assert_eq!(e.code, format!("BUSBAR-{STAMP}-{}", e.number));
    }
    let live: Vec<u16> = file
        .iter()
        .filter(|e| !e.retired)
        .map(|e| e.number)
        .collect();
    assert_eq!(live, ERRORS, "the file and D_ERRORS agree");
    // 7160 is the one number a refusal raises (`Fail::with_error`); it must be declared.
    assert!(ERRORS.contains(&7160), "7160 is declared");
}
