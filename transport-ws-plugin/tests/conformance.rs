// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SDK's conformance suites over this plugin (ABI-MIN3-INTERFACE §14): the transport suite's generic and
//! transport cases, and `migrate`, which `open`s a settings bag through the registry and compares the settled
//! answer. The suites run the linked `PLUGIN` and, in CI, the release cdylib `BUSBAR_PLUGIN_CDYLIB` names, built
//! in its own step with no dev units. This plugin needs nothing from the host, so every `FakeNeeds` is empty.
//!
//! The dial arm runs on `test-seeded`: the handshake key is RFC 6455's example, so the 101 below is scripted.

use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::transport::ROLE_CLIENT;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect, TransportCase};
use busbar_transport_ws_plugin::PLUGIN;

/// The 101 a dial of RFC 6455's example key reads, then one unmasked text frame `hi`.
const ANSWER_AND_MESSAGE: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02hi";

/// The transport suite over the dialled arm: one 101 and one message is one stream.
#[test]
fn the_transport_suite_passes() {
    suites::transport(
        &PLUGIN,
        b"{}",
        &[TransportCase {
            role: ROLE_CLIENT,
            alpn: "http/1.1",
            input: &[ANSWER_AND_MESSAGE],
            expect_streams: 1,
        }],
    );
}

/// The one settings shape is current: `open` settles nothing, whether or not the bag names the ceiling.
#[test]
fn a_current_bag_settles_nothing() {
    for bag in [&b"{}"[..], br#"{"limits.request_body_max_bytes":4096}"#] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[],
            },
        );
    }
}

/// A key this transport never read is refused, as a transport instance was never accepted with one.
#[test]
fn an_unknown_key_is_refused() {
    suites::migrate(
        &PLUGIN,
        br#"{"limits.read_timeout_ms":5}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(R_CONFIG),
    );
}
