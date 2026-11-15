// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **ONE `ws` DOOR, BOTH WAYS IN**: the linked door (`busbar_transport_ws::linked::door`) and this
//! crate's built cdylib (the same door behind the one `export_door!`), each admitted through the
//! loader's ONE door validation and driven through the ONE dispatcher's crossing, give the same
//! Statement and the same answers. The exchange and the negative cases run on the plugin test
//! facade's host (SDK-SAFE-TEST-HOST 3.1-3.4). The published Statement transcript
//! (`support/framer_raw.rs`) still holds the loader's own `Plugin`: it crosses lifecycle slots and
//! an unopened and a closed instance, counts crossings and reads the dropped image's door address,
//! none of which the facade serves yet (core asks P-WS 2 items 3-5).

use std::path::PathBuf;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::mechanism::rendering;
use busbar_contract::abi::mechanism::KindCode;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, IngestIn, CLOSE_NORMAL,
    PIECE_END, PIECE_END_OF_FRAME, SIDE_ACCEPT, SIDE_DIAL, YIELD_ENDED, YIELD_MORE,
};
use busbar_plugin_test::{
    rendering_of, Buf, Called, Hook, Host, Image, LoadError, Loans, Mutant, Opened, Refused,
    Transport,
};
use busbar_transport_ws_plugin::linked;

#[path = "support/interim.rs"]
mod interim;

/// This product's library, as the facade's host looks it up.
const LIB: &str = "busbar_transport_ws_plugin";

/// This product's freshly built cdylib, found as the facade's host finds it (`Image::cdylib`),
/// first hit wins: `BUSBAR_PLUGIN_CDYLIB_<LIB>`, then `BUSBAR_PLUGIN_CDYLIB` when it names this
/// library's file, then `<profile>/<file>`, then `<profile>/examples/<file>`. The file is the
/// platform's dynamic-library name of `LIB`. A named path must be absolute, and a missing
/// artifact is a hard failure.
fn cdylib() -> PathBuf {
    let file = format!(
        "{}{LIB}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let var = format!(
        "BUSBAR_PLUGIN_CDYLIB_{}",
        LIB.to_ascii_uppercase().replace('-', "_")
    );
    let named = std::env::var_os(&var)
        .map(|p| (var, PathBuf::from(p)))
        .or_else(|| {
            std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
                .map(PathBuf::from)
                .filter(|p| p.file_name() == Some(std::ffi::OsStr::new(&file)))
                .map(|p| (String::from("BUSBAR_PLUGIN_CDYLIB"), p))
        });
    let path = match named {
        Some((var, path)) => {
            assert!(path.is_absolute(), "{var} must be absolute");
            path
        }
        None => {
            let exe = std::env::current_exe().expect("the test binary has a path");
            let profile = exe
                .parent()
                .and_then(|d| d.parent())
                .expect("target/<profile>");
            let direct = profile.join(&file);
            if direct.is_file() {
                direct
            } else {
                profile.join("examples").join(&file)
            }
        }
    };
    assert!(
        path.is_file(),
        "build this product's actual cdylib before testing: {}",
        path.display()
    );
    path
}

/// A host the exchange runs on, its dispatcher core's own.
fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The door opened on `host` from `img`.
fn open(host: &Host, img: Image<Transport>) -> Opened<Transport> {
    host.open(img, "the-instance", b"{}")
        .unwrap_or_else(|e| panic!("the door opens: {e:?}"))
}

/// One end of the exchange: its framing, what it wrote to the wire, what it heard.
#[derive(Default)]
struct End {
    framing: u64,
    wire: Vec<u8>,
    frames: Vec<(Vec<u8>, bool)>,
    /// The stream ended whole (`PIECE_END`).
    stream_end: bool,
    ended: bool,
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// The host's sink, `caps` = (wire, frame, pieces), lent afresh to every crossing.
struct Sinks {
    caps: (usize, usize, usize),
}

impl Sinks {
    fn new(caps: (usize, usize, usize)) -> Self {
        Self { caps }
    }

    fn lend(&self, s: &mut Loans<FramerSink>) -> Keys {
        let keys = Keys {
            wire: s.wire(self.caps.0),
            frame: s.frame(self.caps.1),
            pieces: s.pieces(self.caps.2),
        };
        s.now_monotonic_ns(3_000_000_000)
            .now_unix_ns(1_790_000_000_000_000_000);
        keys
    }

    /// Take a READY answer into `end`; true = it asked to be called again.
    fn take<In>(called: Called<'_, In, FramerOut>, keys: &Keys, end: &mut End) -> bool {
        let a = match called {
            Called::Ready(a) => a,
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a framer answered SHORT");
            }
        };
        assert_eq!(
            a.outcome(),
            Outcome::Ready,
            "{:?}",
            a.error().map(String::from_utf8_lossy)
        );
        let y = a.get(|o| o.yielded);
        end.wire
            .extend_from_slice(&a.read(&keys.wire)[..y.wire_len as usize]);
        let frame = a.read(&keys.frame);
        for p in &a.read(&keys.pieces)[..y.pieces_len as usize] {
            let b = &frame[p.offset as usize..(p.offset + p.len) as usize];
            if p.flags & PIECE_END != 0 {
                end.stream_end = true;
                continue;
            }
            match end.frames.last_mut() {
                Some((open, false)) => open.extend_from_slice(b),
                _ => end.frames.push((b.to_vec(), false)),
            }
            if p.flags & PIECE_END_OF_FRAME != 0 {
                end.frames.last_mut().expect("a frame").1 = true;
            }
        }
        end.ended |= y.flags & YIELD_ENDED != 0;
        y.flags & YIELD_MORE != 0
    }

    /// The `YIELD_MORE` re-call: an `ingest` with no new bytes, until the framing has said it all.
    fn again(&self, t: &mut Opened<Transport>, mut more: bool, end: &mut End) {
        let mut calls = 0;
        while more {
            calls += 1;
            assert!(calls < 100_000, "a re-call never ran dry");
            more = self.ingest(t, &[], end);
        }
    }

    fn ingest(&self, t: &mut Opened<Transport>, bytes: &[u8], end: &mut End) -> bool {
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(end.framing).sink(|s| keys = Some(self.lend(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        Self::take(t.call::<{ slot::INGEST }>(i), &keys, end)
    }

    fn begin(&self, t: &mut Opened<Transport>, side: u32, target: &str) -> End {
        let mut end = End::default();
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(side)
            .scheme(SCHEME_PLAIN)
            .target(target)
            .sink(|s| keys = Some(self.lend(s)));
        let keys = keys.expect("the sink was built");
        let called = t.call::<{ slot::BEGIN }>(i);
        if let Called::Ready(a) = &called {
            end.framing = a.get(|o| o.framing);
        }
        let more = Self::take(called, &keys, &mut end);
        self.again(t, more, &mut end);
        end
    }

    /// Carry what `from` has written to `to`.
    fn carry(&self, t: &mut Opened<Transport>, from: &mut End, to: &mut End) {
        let bytes = std::mem::take(&mut from.wire);
        if bytes.is_empty() {
            return;
        }
        let more = self.ingest(t, &bytes, to);
        self.again(t, more, to);
    }

    fn say(&self, t: &mut Opened<Transport>, end: &mut End, message: &str) {
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .end_of_frame(1)
            .sink(|s| keys = Some(self.lend(s)));
        i.bytes(message);
        let keys = keys.expect("the sink was built");
        let more = Self::take(t.call::<{ slot::EMIT }>(i), &keys, end);
        self.again(t, more, end);
    }

    fn finish(&self, t: &mut Opened<Transport>, end: &mut End) {
        let mut i = Loans::<FinishIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .reason(CLOSE_NORMAL)
            .sink(|s| keys = Some(self.lend(s)));
        let keys = keys.expect("the sink was built");
        let more = Self::take(t.call::<{ slot::FINISH }>(i), &keys, end);
        self.again(t, more, end);
    }
}

/// What the exchange left: the upgrade's first lines, what each end heard, whether the far end's
/// stream ended (its `PIECE_END` piece) and its connection with `YIELD_ENDED`.
type Script = (bool, bool, Vec<Vec<u8>>, Vec<Vec<u8>>, bool, bool);

/// One exchange through the dispatcher: the upgrade, one message each way, the dialled end's close.
fn script(t: &mut Opened<Transport>, caps: (usize, usize, usize)) -> Script {
    let host = Sinks::new(caps);
    let mut dial = host.begin(t, SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(t, SIDE_ACCEPT, "");
    let upgrade = dial.wire.starts_with(b"GET /stream HTTP/1.1\r\n");
    host.carry(t, &mut dial, &mut accept);
    let answered = accept.wire.starts_with(b"HTTP/1.1 101");
    host.carry(t, &mut accept, &mut dial);
    host.say(t, &mut dial, "hello");
    host.carry(t, &mut dial, &mut accept);
    host.say(t, &mut accept, "world");
    host.carry(t, &mut accept, &mut dial);
    host.finish(t, &mut dial);
    host.carry(t, &mut dial, &mut accept);
    let whole = |e: &End| -> Vec<Vec<u8>> {
        e.frames
            .iter()
            .filter(|(b, whole)| *whole && !b.is_empty())
            .map(|(b, _)| b.clone())
            .collect()
    };
    let stream_end = accept.stream_end;
    (
        upgrade,
        answered,
        whole(&accept),
        whole(&dial),
        stream_end,
        accept.ended,
    )
}

#[test]
fn the_linked_and_the_dropped_in_door_are_one_framer() {
    let stated = rendering::read(&rendering_of(linked::door).expect("the door states itself"))
        .expect("a readable Statement");
    assert_eq!(stated.name, linked::KEY);
    let h = host();
    let mut linked_door = open(&h, Image::linked(linked::door));
    // Admitted stating what the linked door states: the same plugin, by name and all.
    let mut dropped = open(&h, Image::cdylib(LIB, linked::door));

    for caps in [(64 * 1024, 64 * 1024, 64), (7, 3, 1)] {
        let a = script(&mut linked_door, caps);
        let b = script(&mut dropped, caps);
        assert!(a.0, "a dialled framing opens with the upgrade request");
        assert!(a.1, "an accepted framing answers 101");
        assert_eq!(a.2, [b"hello".to_vec()], "the accepted end heard hello");
        assert_eq!(a.3, [b"world".to_vec()], "the dialled end heard world");
        assert!(a.4, "the far side's stream ends with its PIECE_END piece");
        assert!(a.5, "and its connection with YIELD_ENDED");
        assert_eq!(a, b, "both doors answer alike");
    }
}

/// The door asked for as a hook, linked and dropped in, is refused by admission's `ManifestKind`.
/// The facade's `Image::linked` is kind-checked (`WrongKind` before admission is asked), so the
/// linked half is the door's unchanged mutant stating the door's own Statement (`mutant_as`,
/// admitted as a linked row with no kind pre-check) and the dropped half the cdylib stating it
/// (`cdylib_stated`); both run admission's manifest facts check first, as `load_linked` and
/// `load_dropped` did.
#[test]
fn the_door_asked_for_as_another_kind_is_refused_both_ways() {
    let h = host();
    let statement = rendering_of(linked::door).expect("the door states itself");
    let want = (KindCode::Transport, KindCode::Hook);
    match h.open(
        Image::<Hook>::mutant_as(Mutant::of(linked::door), linked::door),
        "the-instance",
        b"{}",
    ) {
        Err(Refused::Load(LoadError::ManifestKind {
            stated,
            want: asked,
        })) => assert_eq!((stated, asked), want),
        other => panic!("the linked door loaded as a hook: {:?}", other.err()),
    }
    match h.open(
        Image::<Hook>::cdylib_stated(&cdylib(), &statement),
        "the-instance",
        b"{}",
    ) {
        Err(Refused::Load(LoadError::ManifestKind {
            stated,
            want: asked,
        })) => assert_eq!((stated, asked), want),
        other => panic!("the dropped-in door loaded as a hook: {:?}", other.err()),
    }
}

#[path = "support/framer.rs"]
mod framer;
/// The one case still on the loader's own `Plugin` (core asks P-WS 2 items 3-5).
#[path = "support/framer_raw.rs"]
mod framer_raw;
#[path = "support/negative.rs"]
mod negative;
