// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings document: one key, unsigned integers only, nothing else.

use busbar_plugin_sdk::fail::refused;

use super::*;

#[test]
fn no_document_and_the_empty_object_take_the_default_ceiling() {
    for bytes in [&b""[..], b"  ", b"{}"] {
        assert_eq!(load(bytes).unwrap(), 33_554_432);
    }
}

#[test]
fn the_ceiling_is_read_as_an_unsigned_integer() {
    assert_eq!(
        load(br#"{"limits.request_body_max_bytes": 4096}"#).unwrap(),
        4096
    );
    assert_eq!(
        load(br#"{"limits.request_body_max_bytes": 1048576.0}"#).unwrap(),
        1_048_576
    );
    assert_eq!(
        load(br#"{"limits.request_body_max_bytes": 1e6}"#).unwrap(),
        1_000_000
    );
    assert_eq!(
        load(br#"{"limits.request_body_max_bytes": 18446744073709551615}"#).unwrap(),
        usize::try_from(u64::MAX).unwrap_or(usize::MAX)
    );
}

#[test]
fn unknown_keys_null_zero_and_non_integers_are_refused_with_the_plugins_number() {
    for bad in [
        &br#"{"other": 1}"#[..],
        br#"{"limits.request_body_max_bytes": null}"#,
        br#"{"limits.request_body_max_bytes": 0}"#,
        br#"{"limits.request_body_max_bytes": 0.0}"#,
        br#"{"limits.request_body_max_bytes": -1}"#,
        br#"{"limits.request_body_max_bytes": -1.0}"#,
        br#"{"limits.request_body_max_bytes": 1.5}"#,
        br#"{"limits.request_body_max_bytes": 1e20}"#,
        br#"{"limits.request_body_max_bytes": "9"}"#,
        br#"{"limits.request_body_max_bytes": 1, "limits.request_body_max_bytes": 9}"#,
        b"[]",
        b"{",
        b"null",
        b"true",
        b"123",
        b"\"x\"",
        b"{} 1",
    ] {
        let fail = load(bad).unwrap_err();
        assert_eq!(
            fail.code(),
            refused::R_CONFIG,
            "{}",
            String::from_utf8_lossy(bad)
        );
        assert_eq!(fail.error(), ERROR_SETTINGS_REFUSED);
    }
}
