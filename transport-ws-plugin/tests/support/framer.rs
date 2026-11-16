// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The published Statement transcript's own harness check and the suite's profile check: plain
//! tests, no plugin crossed. The transcript itself (`framer_raw.rs`) still holds the loader's own
//! `Plugin` (core asks P-WS 2 items 3-5); it compares the dialled end's frames through
//! `canonical_client_frames`, which the case below proves keeps every protocol and payload error.

/// Preserve every frame/header/payload byte except the random mask and its XOR.
/// An absent mask, truncated frame or changed opcode/payload still fails the fixture.
pub(super) fn canonical_client_frames(wire: &mut [u8]) {
    let mut at = 0;
    while at < wire.len() {
        let mut cursor = std::io::Cursor::new(&wire[at..]);
        let (header, len) = tungstenite::protocol::frame::FrameHeader::parse(&mut cursor)
            .expect("valid client frame header")
            .expect("complete client frame header");
        let mask = header.mask.expect("client frames must be masked");
        let body = at + usize::try_from(cursor.position()).unwrap();
        let end = body
            .checked_add(usize::try_from(len).unwrap())
            .expect("frame length");
        let payload = wire
            .get_mut(body..end)
            .expect("complete client frame payload");
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
        wire[body - 4..body].fill(0);
        at = end;
    }
}

#[test]
fn client_mask_comparison_preserves_protocol_and_payload_errors() {
    let expected = [0x82, 0x82, 0, 0, 0, 0, b'h', b'i'];
    let mut actual = [0x82, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2];
    canonical_client_frames(&mut actual);
    assert_eq!(actual, expected);
    for (changed_byte, difference) in [(0, 3), (6, 1)] {
        let mut changed = expected;
        changed[changed_byte] ^= difference;
        canonical_client_frames(&mut changed);
        assert_ne!(
            changed, expected,
            "changed opcode/payload must not normalize away"
        );
    }
    for mut malformed in [vec![0x82, 2, b'h', b'i'], expected[..7].to_vec()] {
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                canonical_client_frames(&mut malformed);
            }))
            .is_err(),
            "unmasked/truncated client frames must fail"
        );
    }
}
#[test]
fn the_suite_runs_in_the_profile_it_was_asked_to() {
    assert!(
        !(cfg!(debug_assertions) && std::env::var_os("BUSBAR_EXPECT_RELEASE").is_some()),
        "run with --release"
    );
}
