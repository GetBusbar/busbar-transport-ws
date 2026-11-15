// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Malformed metadata and readiness inputs derived from the actual product door: each one a mutant
//! of the real door (`busbar_plugin_test::Mutant`, SDK-SAFE-TEST-HOST 3.4) or a changed Statement,
//! offered to the facade's host, which admits through the loader's real admission. Nothing is
//! forged by hand.
use super::cdylib;
use busbar_contract::abi::mechanism::rendering::{self, RENDERING_MAGIC};
use busbar_contract::abi::mechanism::KindCode;
use busbar_contract::abi::transport::FramePiece;
use busbar_plugin_test::{
    rendering_of, Auth, Export, Hook, Host, Image, LoadError, Mutant, Plane, Refused, Secret,
    StoreV4 as Store, Transport,
};
use busbar_transport_ws_plugin::linked::{door, KEY};

fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The real door's Statement, rendered.
fn stated() -> Vec<u8> {
    rendering_of(door).expect("the door states itself")
}

/// Why `host` refused to load `img`.
fn refused(host: &Host, img: Image<Transport>) -> LoadError {
    match host.open(img, "the-instance", b"{}").err() {
        Some(Refused::Load(e)) => e,
        other => panic!("not refused at load: {other:?}"),
    }
}

fn assert_rebuild(error: &LoadError) {
    assert!(
        error
            .to_string()
            .contains("rebuild against this busbar-contract"),
        "{error}"
    );
}

#[test]
fn red_a_door_at_another_kind_abi_is_refused() {
    let host_abi = KindCode::Transport.abi_version();
    let real = rendering::read(&stated()).expect("a readable Statement");
    assert_eq!(real.kind_abi, host_abi);
    let h = host();
    for abi in [host_abi + 1, host_abi.wrapping_sub(1)] {
        let want = LoadError::KindAbi {
            kind: KindCode::Transport,
            door: abi,
            host: host_abi,
        };
        let e = refused(
            &h,
            Image::<Transport>::mutant(Mutant::of(door).kind_abi(abi)),
        );
        assert_eq!(e, want);
        assert!(e.to_string().contains("rebuild"));
        let mut changed = stated();
        let at = RENDERING_MAGIC.len() + 8;
        changed[at..at + 4].copy_from_slice(&abi.to_le_bytes());
        let e = refused(&h, Image::<Transport>::cdylib_stated(&cdylib(), &changed));
        assert_eq!(
            e,
            LoadError::ManifestKindAbi {
                stated: abi,
                host: host_abi
            }
        );
    }
}

#[test]
fn red_a_door_built_against_another_kind_layout_is_refused() {
    let kind = KindCode::Transport;
    let host_layout = kind.layout_fingerprint();
    let h = host();
    // The real door states this host's layout: it is admitted, which no other layout is (below).
    drop(
        h.open(Image::<Transport>::linked(door), "the-instance", b"{}")
            .expect("the real door states this host's layout"),
    );
    for stated_layout in [host_layout ^ 1, 0] {
        let refused_raw = refused(
            &h,
            Image::<Transport>::mutant(Mutant::of(door).layout(stated_layout)),
        );
        let LoadError::KindLayout {
            kind: named,
            stated: said,
            host: read,
            ..
        } = &refused_raw
        else {
            panic!("{refused_raw:?}")
        };
        assert_eq!((*named, *said, *read), (kind, stated_layout, host_layout));
        assert_rebuild(&refused_raw);
        // The same door offered with the real door's honest Statement is refused alike.
        assert_eq!(
            refused(
                &h,
                Image::<Transport>::mutant_as(Mutant::of(door).layout(stated_layout), door),
            ),
            refused_raw
        );
    }
}

#[test]
fn red_a_transport_built_against_another_frame_piece_is_refused() {
    let host_size = std::mem::size_of::<FramePiece>() as u32;
    let stated_size = host_size - 8;
    let refused_raw = refused(
        &host(),
        Image::<Transport>::mutant(Mutant::of(door).frame_piece_size(stated_size)),
    );
    let LoadError::FramePieceSize {
        stated: said,
        host: read,
        ..
    } = &refused_raw
    else {
        panic!("{refused_raw:?}")
    };
    assert_eq!((*said, *read), (stated_size, host_size));
    assert_rebuild(&refused_raw);
}

#[test]
fn red_a_statement_other_than_the_stated_one_is_refused() {
    let real = stated();
    let version = rendering::read(&real)
        .expect("a readable Statement")
        .version;
    assert!(!version.is_empty(), "the door states a version");
    // A Statement that says the same of another version: one byte of the stated version changed,
    // wherever it is the version that changes.
    let lying = real
        .windows(version.len())
        .enumerate()
        .filter(|(_, w)| *w == version.as_bytes())
        .find_map(|(at, _)| {
            let mut changed = real.clone();
            let last = at + version.len() - 1;
            changed[last] = if changed[last] == b'x' { b'y' } else { b'x' };
            rendering::read(&changed)
                .is_ok_and(|r| r.version != version)
                .then_some(changed)
        })
        .expect("the version is in the rendering");
    assert_ne!(lying, real);
    let h = host();
    assert_eq!(
        refused(&h, Image::<Transport>::cdylib_stated(&cdylib(), &lying)),
        LoadError::StatementMismatch
    );
    assert_eq!(
        refused(
            &h,
            Image::<Transport>::mutant_as(
                Mutant::of(door).version("0.0.0-conformance-restated"),
                door
            ),
        ),
        LoadError::StatementMismatch
    );
}

#[test]
fn red_a_failing_ready_refuses_the_boot() {
    let before = Mutant::failed_readies();
    let answer = host()
        .open(
            Image::<Transport>::mutant(
                Mutant::of(door).failing_ready("conformance: discovery refused"),
            ),
            "the-instance",
            b"{}",
        )
        .err();
    assert_eq!(
        answer,
        Some(Refused::Ready(format!(
            "plugin '{KEY}' ready failed: conformance: discovery refused"
        )))
    );
    assert_eq!(Mutant::failed_readies() - before, 1, "one READY crossing");
}

/// The door, asked for as kind `$k`, is refused as the transport it states, linked and dropped in.
/// The facade's `Image::linked` is kind-checked (`WrongKind` before admission is asked), so the
/// linked half is the door's unchanged mutant stating the door's own Statement (`mutant_as`,
/// admitted as a linked row with no kind pre-check) and the dropped half the cdylib stating it
/// (`cdylib_stated`); both run admission's manifest facts check first, as `load_linked` and
/// `load_dropped` did. A macro, not a generic fn: the kind bound `Host::open` takes is the
/// loader's own trait, which the facade does not name.
macro_rules! wrong_kind {
    ($k:ty, $want:expr) => {{
        let h = host();
        let want = $want;
        assert_eq!(
            h.open(
                Image::<$k>::mutant_as(Mutant::of(door), door),
                "the-instance",
                b"{}"
            )
            .err(),
            Some(Refused::Load(LoadError::ManifestKind {
                stated: KindCode::Transport,
                want
            }))
        );
        assert_eq!(
            h.open(
                Image::<$k>::cdylib_stated(&cdylib(), &stated()),
                "the-instance",
                b"{}"
            )
            .err(),
            Some(Refused::Load(LoadError::ManifestKind {
                stated: KindCode::Transport,
                want
            }))
        );
    }};
}

#[test]
fn red_a_door_asked_for_as_another_kind_is_refused() {
    wrong_kind!(Auth, KindCode::Auth);
    wrong_kind!(Export, KindCode::Export);
    wrong_kind!(Hook, KindCode::Hook);
    wrong_kind!(Plane, KindCode::Plane);
    wrong_kind!(Secret, KindCode::Secret);
    wrong_kind!(Store, KindCode::Store);
}

#[test]
fn the_declared_needs_are_the_statements() {
    let read = rendering::read(&stated()).unwrap();
    assert!(read.needs.is_empty());
    let declares: serde_json::Value =
        serde_json::from_str(include_str!("../../../transport-ws/declares.json")).unwrap();
    assert!(
        declares.get("needs").is_none() || declares["needs"].as_array().is_some_and(Vec::is_empty)
    );
}
