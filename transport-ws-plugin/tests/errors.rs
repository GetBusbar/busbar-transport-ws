// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `docs/diagnostics.json` matches the plugin's declared `ERRORS`.

use busbar_transport_ws::ERRORS;
use serde::Deserialize;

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
    assert!(ERRORS.contains(&7160), "7160 is declared");
}
