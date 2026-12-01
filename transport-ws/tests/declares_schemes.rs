// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ws` transport states what it serves instead of core knowing it: its URL schemes (D_SCHEME), the HTTP
//! upgrade word it takes a conn over for (D_UPGRADE_WORD), that it frames messages (D_MESSAGES) and the head
//! fields it writes itself (D_OWNED_HEAD). Each declared value is judged by the interface's own limits.

use busbar_transport_ws::{OWNED_HEAD, SCHEMES, UPGRADE_WORD};

#[test]
fn the_schemes_are_ws_and_a_secured_wss() {
    let names: Vec<&str> = SCHEMES.iter().map(|s| s.0).collect();
    assert_eq!(names, ["ws", "wss"]);
    let (_, ws_port, ws_flags) = SCHEMES[0];
    let (_, wss_port, wss_flags) = SCHEMES[1];
    assert_eq!((ws_port, ws_flags), (80, 0));
    assert_eq!(
        (wss_port, wss_flags),
        (443, busbar_plugin_sdk::transport::SCH_TLS)
    );
}

#[test]
fn every_declared_value_is_within_the_interface_limits() {
    assert!(SCHEMES.len() <= 8);
    for (scheme, port, _) in SCHEMES {
        let mut chars = scheme.chars();
        assert!(chars.next().is_some_and(|c| c.is_ascii_lowercase()));
        assert!(scheme.len() <= 32);
        assert!(chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c)));
        assert!(port != 0 && port <= 65535);
    }
    assert_eq!(UPGRADE_WORD, "websocket");
    assert!(OWNED_HEAD.len() <= 16);
    assert!(OWNED_HEAD.iter().all(|f| *f == f.to_ascii_lowercase()));
    assert!(OWNED_HEAD.contains(&"upgrade") && OWNED_HEAD.contains(&"sec-websocket-key"));
}
