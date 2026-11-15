// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S RAW-ENTRY TESTS, KEPT ON THEIR CURRENT MECHANISM: the adopted-session and
//! stream-policy cases below enter the door's slots directly, because the plugin test facade
//! cannot yet state what they lend. They set an `in`'s head (its `extensions`: the adopted
//! session, the guest policy; its `ticket`: which unit owns an opening), which `Loans` leaves to
//! the host, and they serve the host's unit services (`unit_hand_in`, `unit_refuse`), which the
//! facade's `HostServices` has no row for, and cross CANCEL and RELEASE by hand, which the facade
//! crosses for no test. Every other door test, and the adopted-session file's tests that lend no
//! head, run through the facade's host (`door_host_tests.rs`). Core ask: handoff p-ws,
//! CORE-ASKS.md.

use super::*;
use std::cell::RefCell;
use std::ffi::c_void;

use busbar_contract::abi::mechanism::call::InHead;
use busbar_contract::abi::mechanism::lifecycle::{slot as life_slot, OpenIn, OpenOut};
use busbar_contract::abi::sdk::door::Entry;
use busbar_contract::abi::transport::{slot, FramePiece, FramerOut as DoorOut, HeadSlots};

mod adopted_session_tests;
mod stream_policy_tests;

/// What [`Poke`] runs on the instance's state.
type Poked = Box<dyn FnOnce(&Ws)>;

thread_local! {
    /// What [`Poke`] runs on the instance's state.
    static POKE: RefCell<Option<Poked>> = const { RefCell::new(None) };
}

/// A test slot: the closure in [`POKE`], run on the open instance's state.
struct Poke;
impl SafeSlot for Poke {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = DoorOut;
    type State = Held<Ws>;
    fn call(
        p: Instance<'_, Held<Ws>, busbar_contract::plugin::markers::TransportKind>,
        _: Lent<'_, FramingIn>,
        _: Out<'_, DoorOut>,
    ) -> Outcome {
        let ws = p.get().map(Held::life).expect("an open instance");
        POKE.with(|c| c.borrow_mut().take().expect("a closure to run"))(ws);
        Outcome::Ready
    }
}

/// Run `f` on the state of the open instance `inst`.
fn poke(inst: *mut c_void, f: impl FnOnce(&Ws) + 'static) {
    POKE.with(|c| *c.borrow_mut() = Some(Box::new(f)));
    // SAFETY: plain C data; all-zero is valid.
    let i: FramingIn = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut o: DoorOut = unsafe { std::mem::zeroed() };
    // SAFETY: the instance `open` answered, not yet closed; the `in` lends nothing.
    let r = unsafe { Safe::<Poke>::enter(inst, slot::TIMER, &i, &mut o) };
    assert_eq!(r, Outcome::Ready);
}

fn sink(frame: &mut [u8], pieces: &mut [FramePiece], heads: &mut [HeadSlots]) -> FramerSink {
    // SAFETY: plain C data; all-zero is valid.
    let mut s: FramerSink = unsafe { std::mem::zeroed() };
    s.frame = frame.as_mut_ptr();
    s.frame_cap = frame.len();
    s.pieces = pieces.as_mut_ptr();
    s.pieces_cap = pieces.len();
    s.heads = heads.as_mut_ptr();
    s.heads_cap = heads.len();
    s
}

/// One answer's lent buffers.
struct Lend {
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    heads: Vec<HeadSlots>,
}

impl Lend {
    fn new(wire: usize, frame: usize, pieces: usize, heads: usize) -> Self {
        Self {
            wire: vec![0; wire],
            frame: vec![0; frame],
            // SAFETY: plain C data; all-zero is valid.
            pieces: vec![unsafe { std::mem::zeroed::<FramePiece>() }; pieces],
            heads: vec![HeadSlots::default(); heads],
        }
    }

    fn roomy() -> Self {
        Self::new(64 * 1024, 64 * 1024, 16, 1)
    }

    fn sink(&mut self) -> FramerSink {
        let mut s = sink(&mut self.frame, &mut self.pieces, &mut self.heads);
        s.wire = self.wire.as_mut_ptr();
        s.wire_cap = self.wire.len();
        s
    }
}

/// What one answer said: its outcome, its wire bytes, each piece (bytes, flags), each head's reason
/// phrase, and its yield flags.
struct Said {
    outcome: Outcome,
    wire: Vec<u8>,
    pieces: Vec<(Vec<u8>, u16)>,
    reasons: Vec<Vec<u8>>,
    flags: u32,
}

fn said(r: Outcome, o: &DoorOut, l: &Lend) -> Said {
    use busbar_contract::abi::transport::check::{check_framer, check_head_slots};
    if r == Outcome::Ready {
        let n = o.yielded.pieces_len as usize;
        check_framer(
            r,
            o,
            &l.pieces[..n],
            l.wire.len() as u64,
            l.frame.len() as u64,
            l.pieces.len() as u64,
        )
        .expect("the answer passes the kind's check");
        check_head_slots(o, &l.heads, l.heads.len() as u64).expect("the head slots pass");
    }
    let span = |at: u64, len: u64| l.frame[at as usize..(at + len) as usize].to_vec();
    Said {
        outcome: r,
        wire: l.wire[..o.yielded.wire_len as usize].to_vec(),
        pieces: l.pieces[..o.yielded.pieces_len as usize]
            .iter()
            .map(|p| (span(p.offset, p.len), p.flags))
            .collect(),
        reasons: l.heads[..o.yielded.heads_len as usize]
            .iter()
            .map(|h| span(h.reason.offset, h.reason.len))
            .collect(),
        flags: o.yielded.flags,
    }
}

/// An open instance.
fn instance() -> *mut c_void {
    // SAFETY: plain C data; all-zero is valid.
    let i: OpenIn = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut o: OpenOut = unsafe { std::mem::zeroed() };
    // SAFETY: no instance yet, and an `in` lending nothing.
    let r =
        unsafe { Safe::<life::Open<Ws>>::enter(std::ptr::null_mut(), life_slot::OPEN, &i, &mut o) };
    assert_eq!(r, Outcome::Ready);
    o.instance
}

/// Close the instance `p`.
fn shut(p: *mut c_void) {
    // SAFETY: plain C data; all-zero is valid.
    let i: InHead = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut o: OutHead = unsafe { std::mem::zeroed() };
    // SAFETY: the instance `open` answered, closed once, with no op in flight.
    let r = unsafe { Safe::<life::Close<Ws>>::enter(p, life_slot::CLOSE, &i, &mut o) };
    assert_eq!(r, Outcome::Ready);
}

/// `begin` on `side` toward `target`, with opening `fields`: the answer and the framing.
fn begin(
    p: *mut c_void,
    side: u32,
    target: &'static str,
    fields: &[(&'static [u8], &'static [u8])],
    l: &mut Lend,
) -> (Said, u64) {
    use busbar_contract::abi::mechanism::call::Field;
    let fields: Vec<Field> = fields
        .iter()
        .map(|(n, v)| Field {
            name: AbiStr {
                ptr: n.as_ptr(),
                len: n.len(),
            },
            value: AbiStr {
                ptr: v.as_ptr(),
                len: v.len(),
            },
        })
        .collect();
    // SAFETY: plain C data; all-zero is valid.
    let mut i: BeginIn = unsafe { std::mem::zeroed() };
    i.side = side;
    i.scheme = busbar_contract::abi::host::service::SCHEME_PLAIN;
    i.target = AbiStr {
        ptr: target.as_ptr(),
        len: target.len(),
    };
    i.fields = fields.as_ptr();
    i.fields_len = fields.len();
    i.sink = l.sink();
    // SAFETY: as above.
    let mut o: DoorOut = unsafe { std::mem::zeroed() };
    // SAFETY: the open instance; the `in` lends `fields`, `target` and the sink, live for the call.
    let r = unsafe { Safe::<Begin>::enter(p, slot::BEGIN, &i, &mut o) };
    (said(r, &o, l), o.framing)
}

/// `ingest` of `bytes` (`end`: the carrier ended) on framing `token`; no bytes and no end is the
/// `YIELD_MORE` re-call.
fn ingest(p: *mut c_void, token: u64, bytes: &[u8], end: bool, l: &mut Lend) -> Said {
    // SAFETY: plain C data; all-zero is valid.
    let mut i: IngestIn = unsafe { std::mem::zeroed() };
    i.framing = token;
    i.bytes = bytes.as_ptr();
    i.len = bytes.len();
    i.end = u32::from(end);
    i.sink = l.sink();
    // SAFETY: as above.
    let mut o: DoorOut = unsafe { std::mem::zeroed() };
    // SAFETY: the open instance; the `in` lends `bytes` and the sink, live for the call.
    let r = unsafe { Safe::<Ingest>::enter(p, slot::INGEST, &i, &mut o) };
    said(r, &o, l)
}

/// `emit` of one whole binary message on framing `token`.
fn emit(p: *mut c_void, token: u64, bytes: &[u8], l: &mut Lend) -> Said {
    // SAFETY: plain C data; all-zero is valid.
    let mut i: EmitIn = unsafe { std::mem::zeroed() };
    i.framing = token;
    i.bytes = bytes.as_ptr();
    i.len = bytes.len();
    i.end_of_frame = 1;
    i.sink = l.sink();
    // SAFETY: as above.
    let mut o: DoorOut = unsafe { std::mem::zeroed() };
    // SAFETY: the open instance; the `in` lends `bytes` and the sink, live for the call.
    let r = unsafe { Safe::<Emit>::enter(p, slot::EMIT, &i, &mut o) };
    said(r, &o, l)
}

/// `finish` of framing `token`, an orderly close.
fn finish(p: *mut c_void, token: u64, l: &mut Lend) -> Said {
    // SAFETY: plain C data; all-zero is valid.
    let mut i: FinishIn = unsafe { std::mem::zeroed() };
    i.framing = token;
    i.sink = l.sink();
    // SAFETY: as above.
    let mut o: DoorOut = unsafe { std::mem::zeroed() };
    // SAFETY: the open instance; the `in` lends the sink, live for the call.
    let r = unsafe { Safe::<Finish>::enter(p, slot::FINISH, &i, &mut o) };
    said(r, &o, l)
}

const UPGRADE: &[u8] = b"GET /echo HTTP/1.1\r\nHost: svc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

/// An accepted framing past its upgrade, on instance `p`.
fn accepted(p: *mut c_void) -> u64 {
    let (_, token) = begin(p, SIDE_ACCEPT, "", &[], &mut Lend::roomy());
    let up = ingest(p, token, UPGRADE, false, &mut Lend::roomy());
    assert!(up.wire.starts_with(b"HTTP/1.1 101"));
    token
}
