// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF 15.4: the plugin links no `rand`. Client frame masks reach the protocol machine through the tungstenite
//! fork's `MaskSource` (drawn from `Host::random_into`), so the fork is built without its `rand` feature and
//! its lock entry names no `rand`.

use std::path::Path;

fn lock() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn the_tungstenite_lock_entry_names_no_rand() {
    let lock = lock();
    let entry = lock
        .split("[[package]]")
        .find(|block| block.contains("\nname = \"tungstenite\"\n"))
        .expect("the lock holds tungstenite");
    assert!(
        entry.contains("MattJackson/tungstenite-rs"),
        "tungstenite comes from the reviewed fork: {entry}"
    );
    assert!(
        !entry.lines().any(|line| {
            // A dependency row is `"rand"`, or `"rand 0.9.2"` when the lock holds more than one rand.
            let dep = line.trim().trim_end_matches(',');
            dep == "\"rand\"" || dep.starts_with("\"rand ")
        }),
        "tungstenite must build without its rand feature (client masks come from the host): {entry}"
    );
}

#[test]
fn the_plugin_sources_do_not_name_rand() {
    for dir in ["../transport-ws/src", "src"] {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut stack = vec![root];
        while let Some(path) = stack.pop() {
            let Ok(meta) = std::fs::metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                for entry in std::fs::read_dir(&path).expect("readable").flatten() {
                    stack.push(entry.path());
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("utf-8 source");
                for (n, line) in text.lines().enumerate() {
                    let code = line.split("//").next().unwrap_or("");
                    assert!(
                        !code.contains("rand::") && !code.contains("use rand"),
                        "{}:{}: the plugin draws random bytes only from the host",
                        path.display(),
                        n + 1
                    );
                }
            }
        }
    }
}
