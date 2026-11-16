// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's answer filling and its framings' lifetimes, through the plugin test facade's host
//! (SDK-SAFE-TEST-HOST 3.2): a test door is opened by core's real admission and dispatcher, and
//! every crossing is the dispatcher's, judged by the transport kind's own answer checks, with no
//! `unsafe`. The test door is this door's table with three test slots in it: TIMER fills a queue
//! the test built ([`Fill`]), DETACH runs a closure on the open instance's state ([`Poke`]), and
//! CLOSE counts the door's own answers ([`Closing`]); INGEST and EMIT are the door's own, their
//! bodies' allocations counted on demand ([`Counted`]). Every other slot is the door's own. The
//! adopted-session file's cases that lend no head (its answer machine's own units, a side neither
//! accept nor dial, `encode`, a `locate` target that is not text, the Statement's capability) are
//! here too; the ones that set an `in`'s head stay on raw entry (`door_fill_tests.rs`).

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::InHead;
use busbar_contract::abi::mechanism::rendering;
use busbar_contract::abi::transport::{slot, FramePiece, FramerOut as DoorOut, HeadSlots};
use busbar_plugin_test::{rendering_of, Buf, Called, Host, Image, Loans, Opened, Transport};

use crate::frame::HostTime;

/// What [`Poke`] runs on the instance's state.
type Poked = Box<dyn FnOnce(&Ws)>;

thread_local! {
    /// The queue [`Fill`] hands over, and what [`Poke`] runs on the instance's state. A kind op
    /// crosses on the calling thread.
    static OWED: RefCell<Option<Owed>> = const { RefCell::new(None) };
    static POKE: RefCell<Option<Poked>> = const { RefCell::new(None) };
}

/// The door's CLOSE answers ([`Closing`]): READY, and anything else. Process-wide, because the
/// loader crosses a lifecycle slot on its own thread; each test runs in its own process.
static CLOSED_READY: AtomicUsize = AtomicUsize::new(0);
static CLOSED_OTHER: AtomicUsize = AtomicUsize::new(0);

/// While set, [`Counted`] counts the allocations its slot body makes into [`COUNTED`].
static COUNTING: AtomicBool = AtomicBool::new(false);
static COUNTED: AtomicUsize = AtomicUsize::new(0);

/// A test slot: [`fill`] of the queue in [`OWED`] into the lent sink, as every framer op answers.
struct Fill;
impl SafeSlot for Fill {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = DoorOut;
    type State = Held<Ws>;
    fn call(
        _: Instance<'_, Held<Ws>, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FramingIn>,
        mut o: Out<'_, DoorOut>,
    ) -> Outcome {
        OWED.with(|c| {
            let mut owed = c.borrow_mut();
            fill(
                owed.as_mut().expect("a queue to fill from"),
                i.field(|x| &x.sink),
                &mut o,
            );
        });
        Outcome::Ready
    }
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

/// CLOSE, the door's own, its answer counted ([`CLOSED_READY`], [`CLOSED_OTHER`]): the facade's
/// host closes an instance as it drops it and answers the test nothing. A close that panics counts
/// nothing.
struct Closing;
impl SafeSlot for Closing {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = InHead;
    type Out = OutHead;
    type State = Held<Ws>;
    fn call(
        p: Instance<'_, Held<Ws>, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, InHead>,
        o: Out<'_, OutHead>,
    ) -> Outcome {
        let closed = <life::Close<Ws> as SafeSlot>::call(p, i, o);
        if closed == Outcome::Ready {
            CLOSED_READY.fetch_add(1, Ordering::SeqCst);
        } else {
            CLOSED_OTHER.fetch_add(1, Ordering::SeqCst);
        }
        closed
    }
}

/// The door's own slot `S`, its body's allocations counted while [`COUNTING`] is set: exactly
/// what the slot's logic and the framer allocate, as entering the slot directly counted them. The
/// dispatcher's crossing and the image's trampoline around it are core's and stay outside, and so
/// does the trampoline's log capture: the first crossing makes the image's capture the `log`
/// logger at every level, so each `trace!` the protocol library writes per frame would be
/// formatted and kept inside the body (the SDK's cost, not the framer's). While a body is counted,
/// `log` is off, as it was for the old direct entry, which no logger was installed for, and as it
/// is for the library's own baseline.
struct Counted<S>(std::marker::PhantomData<S>);
impl<S> SafeSlot for Counted<S>
where
    S: SafeSlot<Kind = busbar_contract::plugin::markers::TransportKind, State = Held<Ws>>,
{
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = S::In;
    type Out = S::Out;
    type State = Held<Ws>;
    fn call(
        p: Instance<'_, Held<Ws>, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, S::In>,
        o: Out<'_, S::Out>,
    ) -> Outcome {
        if !COUNTING.load(Ordering::SeqCst) {
            return S::call(p, i, o);
        }
        let level = log::max_level();
        log::set_max_level(log::LevelFilter::Off);
        let mut answered = Outcome::Fault;
        let counted = crate::faults_tests::WATCH.armed_here(b"", || answered = S::call(p, i, o));
        log::set_max_level(level);
        COUNTED.fetch_add(counted.allocs, Ordering::SeqCst);
        answered
    }
}

busbar_contract::plugin_door! {
    ops: Ops,
    statement: STATEMENT,
    lifecycle: {
        validate: Safe<life::Validate<Ws>>,
        open: Safe<life::Open<Ws>>,
        refresh: Safe<Refresh>,
        retire: Safe<life::Retire<Ws>>,
        tick: Safe<life::Tick<Ws>>,
        drive: Safe<life::Drive<Ws>>,
        cancel: Safe<policy::Cancel>,
        release: Safe<life::Release<Ws>>,
        close: Safe<Closing>,
    },
    kind_ops: {
        listen: Safe<Listen>,
        accept: Safe<Accept>,
        dial: Safe<Dial>,
        read: Safe<Read>,
        write: Safe<Write>,
        flush: Safe<Flush>,
        shut: Safe<Shut>,
        arrival: Safe<Arrival>,
        locate: Safe<Locate>,
        begin: Safe<Begin>,
        ingest: Safe<Counted<Ingest>>,
        emit: Safe<Counted<Emit>>,
        encode: Safe<Encode>,
        refuse: Safe<Refuse>,
        finish: Safe<Finish>,
        detach: Safe<Poke>,
        adopt: Safe<Adopt>,
        timer: Safe<Fill>,
    },
}

/// One answer's lent buffers, by capacity: wire, frame, pieces and heads.
#[derive(Clone, Copy)]
struct Lend {
    wire: usize,
    frame: usize,
    pieces: usize,
    heads: usize,
}

impl Lend {
    fn new(wire: usize, frame: usize, pieces: usize, heads: usize) -> Self {
        Self {
            wire,
            frame,
            pieces,
            heads,
        }
    }

    fn roomy() -> Self {
        Self::new(64 * 1024, 64 * 1024, 16, 1)
    }

    /// Lends a sink of these capacities; answers the keys to its buffers.
    fn sink(self, s: &mut Loans<FramerSink>) -> Keys {
        Keys {
            wire: s.wire(self.wire),
            frame: s.frame(self.frame),
            pieces: s.pieces(self.pieces),
            heads: s.heads(self.heads),
        }
    }
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
    heads: Buf<HeadSlots>,
}

/// What one answer said: its outcome, its wire bytes, each piece (bytes, flags), each head's reason
/// phrase, its yield flags, the framing it named, and the whole frame buffer it was lent.
struct Said {
    outcome: Outcome,
    wire: Vec<u8>,
    pieces: Vec<(Vec<u8>, u16)>,
    reasons: Vec<Vec<u8>>,
    flags: u32,
    framing: u64,
    frame: Vec<u8>,
}

/// Reads one crossing's answer. The dispatcher judges every framer answer by the transport kind's
/// checks (`check_framer`, its field blocks, its head slots) before it hands it back: an answer
/// that fails them is a FAULT.
fn said<In>(called: Called<'_, In, DoorOut>, k: &Keys) -> Said {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer answered SHORT");
        }
    };
    let outcome = a.outcome();
    assert_ne!(
        outcome,
        Outcome::Fault,
        "the answer passes the kind's check: {:?}",
        a.error().map(String::from_utf8_lossy)
    );
    let y = a.get(|o| o.yielded);
    let frame = a.read(&k.frame);
    let span = |at: u64, len: u64| frame[at as usize..(at + len) as usize].to_vec();
    Said {
        outcome,
        wire: a.read(&k.wire)[..y.wire_len as usize].to_vec(),
        pieces: a.read(&k.pieces)[..y.pieces_len as usize]
            .iter()
            .map(|p| (span(p.offset, p.len), p.flags))
            .collect(),
        reasons: a.read(&k.heads)[..y.heads_len as usize]
            .iter()
            .map(|h| span(h.reason.offset, h.reason.len))
            .collect(),
        flags: y.flags,
        framing: a.get(|o| o.framing),
        frame: frame.to_vec(),
    }
}

/// The test door, opened through the facade's host.
struct Door {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
}

impl Door {
    fn open() -> Self {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(
                Image::<Transport>::linked(MACRO_DOOR.door_fn()),
                "ws-door-tests",
                b"{}",
            )
            .expect("the test door opens");
        Self { t, _host: host }
    }

    /// Closes the instance: the door's CLOSE answers READY.
    fn shut(self) {
        let before = (
            CLOSED_READY.load(Ordering::SeqCst),
            CLOSED_OTHER.load(Ordering::SeqCst),
        );
        let Self { t, _host: host } = self;
        drop(t);
        let after = (
            CLOSED_READY.load(Ordering::SeqCst),
            CLOSED_OTHER.load(Ordering::SeqCst),
        );
        assert_eq!(
            (after.0 - before.0, after.1 - before.1),
            (1, 0),
            "the instance closes: one CLOSE, answered READY"
        );
        drop(host);
    }

    /// Allocations per call of `op`, in steady state: 64 calls to warm up, then `ROUNDS` with the
    /// door's INGEST and EMIT bodies counted ([`Counted`]).
    fn slot_allocs(&mut self, mut op: impl FnMut(&mut Self)) -> f64 {
        use crate::faults_tests::ROUNDS;
        for _ in 0..64 {
            op(self);
        }
        COUNTED.store(0, Ordering::SeqCst);
        COUNTING.store(true, Ordering::SeqCst);
        for _ in 0..ROUNDS {
            op(self);
        }
        COUNTING.store(false, Ordering::SeqCst);
        COUNTED.load(Ordering::SeqCst) as f64 / ROUNDS as f64
    }

    /// [`fill`] `owed` into a sink of `l`, through the door: the answer.
    fn fill(&mut self, owed: &mut Owed, l: Lend) -> Said {
        OWED.with(|c| *c.borrow_mut() = Some(std::mem::take(owed)));
        let mut i = Loans::<FramingIn>::new();
        let mut keys = None;
        i.sink(|s| keys = Some(l.sink(s)));
        let keys = keys.expect("the sink was built");
        let answer = said(self.t.call::<{ slot::TIMER }>(i), &keys);
        assert_eq!(answer.outcome, Outcome::Ready);
        *owed = OWED
            .with(|c| c.borrow_mut().take())
            .expect("the queue comes back");
        answer
    }

    /// Run `f` on the open instance's state.
    fn poke(&mut self, f: impl FnOnce(&Ws) + 'static) {
        POKE.with(|c| *c.borrow_mut() = Some(Box::new(f)));
        match self.t.call::<{ slot::DETACH }>(Loans::<FramingIn>::new()) {
            Called::Ready(a) => assert_eq!(a.outcome(), Outcome::Ready, "{:?}", a.error()),
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a poke answered SHORT");
            }
        }
    }

    /// `begin` on `side` toward `target`, with opening `fields`: the answer and the framing.
    fn begin(
        &mut self,
        side: u32,
        target: &str,
        fields: &[(&[u8], &[u8])],
        l: Lend,
    ) -> (Said, u64) {
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(side)
            .scheme(SCHEME_PLAIN)
            .target(target)
            .sink(|s| keys = Some(l.sink(s)));
        if !fields.is_empty() {
            i.fields(|list| {
                for &(name, value) in fields {
                    list.push(|f| {
                        f.name(name).value(value);
                    });
                }
            });
        }
        let keys = keys.expect("the sink was built");
        let answer = said(self.t.call::<{ slot::BEGIN }>(i), &keys);
        let framing = answer.framing;
        (answer, framing)
    }

    /// `ingest` of `bytes` (`end`: the carrier ended) on framing `token`; no bytes and no end is
    /// the `YIELD_MORE` re-call.
    fn ingest(&mut self, token: u64, bytes: &[u8], end: bool, l: Lend) -> Said {
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(token)
            .end(u32::from(end))
            .sink(|s| keys = Some(l.sink(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        said(self.t.call::<{ slot::INGEST }>(i), &keys)
    }

    /// `emit` of one whole binary message on framing `token`.
    fn emit(&mut self, token: u64, bytes: &[u8], l: Lend) -> Said {
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(token)
            .end_of_frame(1)
            .sink(|s| keys = Some(l.sink(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        said(self.t.call::<{ slot::EMIT }>(i), &keys)
    }

    /// `finish` of framing `token`, an orderly close.
    fn finish(&mut self, token: u64, l: Lend) -> Said {
        let mut i = Loans::<FinishIn>::new();
        let mut keys = None;
        i.framing(token).sink(|s| keys = Some(l.sink(s)));
        let keys = keys.expect("the sink was built");
        said(self.t.call::<{ slot::FINISH }>(i), &keys)
    }

    /// An accepted framing past its upgrade.
    fn accepted(&mut self) -> u64 {
        let (_, token) = self.begin(SIDE_ACCEPT, "", &[], Lend::roomy());
        let up = self.ingest(token, UPGRADE, false, Lend::roomy());
        assert!(up.wire.starts_with(b"HTTP/1.1 101"));
        token
    }
}

const UPGRADE: &[u8] = b"GET /echo HTTP/1.1\r\nHost: svc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

/// The far end's switching answer to the upgrade request `request`.
fn switching(request: &[u8]) -> Vec<u8> {
    let request = String::from_utf8_lossy(request);
    let key = request
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .expect("a key");
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        tungstenite::handshake::derive_accept_key(key.as_bytes())
    )
    .into_bytes()
}

/// A response reason accompanies only its head's first piece and never stalls that piece.
#[test]
fn a_reason_rides_only_beside_its_heads_first_piece() {
    let head = |reason: &[u8]| {
        let mut head = Piece::plain(0, b"x-a: 1\r\n".to_vec(), true);
        head.fields = true;
        head.reason = Some(reason.to_vec());
        head
    };
    let mut door = Door::open();
    let mut run = |owed: &mut Owed, cap: usize| {
        let o = door.fill(owed, Lend::new(0, cap, 4, 2));
        let phrase = o.reasons.first().cloned();
        (o.pieces.len(), o.reasons.len(), phrase)
    };

    let mut owed = Owed::default();
    owed.pieces.push_back(head(b"Unauthorized"));
    let (pieces, heads, _) = run(&mut owed, 13);
    assert!(pieces >= 1, "the head moves");
    assert_eq!(heads, 0, "without its phrase, which never goes out alone");

    let mut owed = Owed::default();
    owed.pieces
        .push_back(Piece::plain(1, b"0123456789".to_vec(), true));
    owed.pieces.push_back(head(b"Unauthorized"));
    let (pieces, heads, _) = run(&mut owed, 24);
    assert_eq!((pieces, heads), (1, 0), "only the first piece went");
    assert!(owed.pieces[0].reason.is_some(), "the phrase waits");
    let (pieces, heads, phrase) = run(&mut owed, 24);
    assert_eq!((pieces, heads), (1, 1));
    assert_eq!(phrase.as_deref(), Some(&b"Unauthorized"[..]));

    let mut owed = Owed::default();
    owed.pieces.push_back(head(b"Unauthorized"));
    let (pieces, heads, phrase) = run(&mut owed, 64);
    assert_eq!((pieces, heads), (1, 1));
    assert_eq!(phrase.as_deref(), Some(&b"Unauthorized"[..]));
    door.shut();
}

/// Finishing a framing whose operation panicked removes it from the framer.
#[test]
fn a_panicked_framing_is_forgotten_by_the_framer_at_its_finish() {
    let mut door = Door::open();
    let state = std::rc::Rc::new(std::cell::Cell::new(0));
    let opened = std::rc::Rc::clone(&state);
    door.poke(move |inst| {
        let mut sink_out = Owed::default();
        let mut c = Collect {
            owed: &mut sink_out,
            now: HostTime { unix_nanos: 0 },
            opening: true,
            direct: None,
        };
        let state = inst
            .framer
            .open_with(Side::Dial, "ws://127.0.0.1:9/x", &[], &mut c)
            .expect("the dial opens");
        opened.set(state);
        let slot: OwedSlot = Arc::new(Mutex::new(Owed::default()));
        inst.queues().insert(state, Arc::clone(&slot));

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = slot.lock();
            panic!("an op panicked");
        }));
        assert!(slot.is_poisoned());
    });
    let state = state.get();
    // A FINISH that lends no sink.
    let mut i = Loans::<FinishIn>::new();
    i.framing(state);
    match door.t.call::<{ slot::FINISH }>(i) {
        Called::Ready(a) => assert_eq!(a.outcome(), Outcome::Failed),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer answered SHORT");
        }
    }
    door.poke(move |inst| {
        assert!(
            !inst.queues().contains_key(&state),
            "the door's queue is gone"
        );
        assert!(!inst.framer.holds(state), "the framer's state is gone too");
    });
    door.shut();
}

/// Hand `owed` over through a sink of the given caps, one fill at a time, until it is dry: every
/// answer's wire run and frame pieces (bytes, flags), in order.
fn drain_owed(
    door: &mut Door,
    owed: &mut Owed,
    wire_cap: usize,
    frame_cap: usize,
) -> (Vec<u8>, Vec<(Vec<u8>, u16)>) {
    let (mut wire_out, mut got) = (Vec::new(), Vec::new());
    for _ in 0..1_000_000 {
        let o = door.fill(owed, Lend::new(wire_cap, frame_cap, 4, 1));
        wire_out.extend_from_slice(&o.wire);
        got.extend(o.pieces);
        if o.flags & YIELD_MORE == 0 {
            return (wire_out, got);
        }
    }
    panic!("a re-call never ran dry");
}

/// Large pieces and wire output are handed over intact and in order across recalls.
#[test]
fn a_large_piece_and_wire_are_handed_over_intact_across_recalls() {
    let message: Vec<u8> = (0..1000_u32).map(|n| (n % 251) as u8).collect();
    let wire_bytes: Vec<u8> = (0..700_u32).map(|n| (n % 241) as u8 + 1).collect();
    let mut owed = Owed::default();
    owed.push(&wire_bytes, true);
    owed.pieces
        .push_back(Piece::plain(7, message.clone(), true));
    let mut door = Door::open();
    let (wire, got) = drain_owed(&mut door, &mut owed, 100, 64);
    assert_eq!(wire, wire_bytes);
    let joined: Vec<u8> = got.iter().flat_map(|(b, _)| b.clone()).collect();
    assert_eq!(joined, message);
    assert!(got.len() >= 1000 / 64);
    let last = got.len() - 1;
    for (i, (_, flags)) in got.iter().enumerate() {
        assert_eq!(
            flags & PIECE_END_OF_FRAME != 0,
            i == last,
            "the end of the frame is stated on the last piece only"
        );
    }
    assert!(owed.wire.is_empty() && owed.pieces.is_empty());
    door.shut();
}

/// Partial handover retains the buffer without moving its remainder.
#[test]
fn handing_over_a_large_piece_or_wire_moves_no_remainder() {
    let mut owed = Owed::default();
    owed.push(&[0xAA; 300], true);
    owed.pieces
        .push_back(Piece::plain(1, vec![0xBB; 500], true));
    let ptr = owed.pieces[0].bytes.as_ptr();
    let mut door = Door::open();
    let o = door.fill(&mut owed, Lend::new(100, 64, 4, 1));
    assert_eq!(o.wire.len(), 100);
    assert_eq!(o.wire, [0xAA; 100]);
    assert_eq!(o.pieces.len(), 1);
    assert_eq!(
        owed.pieces[0].bytes.len(),
        500,
        "the piece's buffer is whole"
    );
    assert_eq!(owed.pieces[0].bytes.as_ptr(), ptr);
    assert_eq!(owed.pieces[0].at, 64, "the piece reads on from the offset");
    assert_eq!(owed.wire_at, 100, "the wire reads on from the offset");
    assert_eq!(owed.wire.len(), 300, "the wire's buffer is whole");
    assert!(
        owed.wire[..100].iter().all(|&b| b == 0),
        "the handed-over wire is wiped in place"
    );
    assert!(owed.wire[100..].iter().all(|&b| b == 0xAA));
    door.shut();
}

/// Wire capacity follows its backlog rather than total throughput.
#[test]
fn the_wire_s_capacity_follows_its_backlog_not_its_throughput() {
    let mut owed = Owed::default();
    for _ in 0..500 {
        owed.push(&[0x5A; 101], true);
        owed.consume(100);
        let backlog = owed.wire_owed().len();
        assert!(
            owed.wire.capacity() <= 2 * (backlog + 101),
            "capacity {} for a backlog of {backlog}",
            owed.wire.capacity()
        );
    }
}

/// A KEPT PIECE BUFFER GIVES BACK WHAT ONE LARGE MESSAGE GREW IT PAST [`KEEP_BYTES`]: a framing in
/// steady state holds working-size spares, not its high-water mark eight times over.
#[test]
fn a_kept_piece_buffer_is_bounded() {
    let mut owed = Owed::default();
    owed.recycle(vec![7; 4 * 1024 * 1024]);
    owed.recycle(Vec::with_capacity(1024));
    assert_eq!(owed.spare.len(), 2, "both are kept");
    for b in &owed.spare {
        assert!(b.capacity() <= KEEP_BYTES, "kept at {} bytes", b.capacity());
    }
    assert!(
        owed.spare[1].capacity() >= 1024,
        "a working-size buffer is kept whole"
    );
}

/// ONLY THE OPENING IS WIPED (PL10): the bytes a framing's opening owed (a dialled upgrade request
/// carries its auth's credential lines) are wiped as they are handed over and when the buffer
/// outgrows them; the message bytes owed after them are handed over as they are, never wiped.
#[test]
fn only_the_opening_is_wiped_as_it_is_handed_over() {
    let mut owed = Owed::default();
    owed.push(&[0xC5; 40], true);
    owed.push(&[0x11; 10], false);
    owed.consume(30);
    assert!(
        owed.wire[..30].iter().all(|&b| b == 0),
        "the handed-over opening is wiped"
    );

    let big = vec![0x22; 4 * owed.wire.capacity()];
    owed.push(&big, false);
    assert_eq!(owed.secret, 10, "the opening bytes still owed stay marked");
    owed.consume(15);
    assert!(
        owed.wire[..10].iter().all(|&b| b == 0),
        "the rest of the opening is wiped"
    );
    assert!(
        owed.wire[10..15].iter().all(|&b| b == 0x11),
        "a message byte is handed over as it is"
    );
}

/// A drained wire releases capacity grown beyond `KEEP_BYTES`.
#[test]
fn a_drained_wire_is_bounded() {
    let mut owed = Owed::default();
    owed.push(&vec![0x33; 4 * 1024 * 1024], false);
    let all = owed.wire_owed().len();
    owed.consume(all);
    assert!(
        owed.wire.capacity() <= KEEP_BYTES,
        "kept at {} bytes",
        owed.wire.capacity()
    );
    let mut owed = Owed::default();
    owed.push(&[0x44; 1024], false);
    let kept = owed.wire.capacity();
    owed.consume(1024);
    assert_eq!(
        owed.wire.capacity(),
        kept,
        "a working-size buffer is kept whole"
    );
}

/// The carrier's end reaches the framing machine through the plugin door.
#[test]
fn the_carriers_end_reaches_the_machine_through_the_door() {
    let mut door = Door::open();
    let token = door.accepted();
    let end = door.ingest(token, &[], true, Lend::roomy());
    assert_eq!(end.outcome, Outcome::Ready);
    let (why, flags) = end.pieces.last().expect("an end piece");
    assert_ne!(flags & PIECE_STREAM_FAILED, 0, "the stream ends failed");
    assert_eq!(
        why,
        b"the carrier ended with no WebSocket closing handshake"
    );
    assert_ne!(end.flags & YIELD_ENDED, 0, "the connection ended");

    let (_, token) = door.begin(SIDE_ACCEPT, "", &[], Lend::roomy());
    let cut = door.ingest(token, b"GET /echo HTTP/1.1\r\nHost", true, Lend::roomy());
    assert_eq!(cut.outcome, Outcome::Ready);
    let (why, flags) = cut.pieces.last().expect("an end piece");
    assert_ne!(flags & PIECE_STREAM_FAILED, 0);
    assert_eq!(why, b"the WebSocket opening handshake failed");
    assert_ne!(cut.flags & YIELD_ENDED, 0);
    door.shut();
}

/// A finished framing is removed once its owed output drains.
#[test]
fn a_finished_framing_is_gone_once_drained() {
    let mut door = Door::open();
    let token = door.accepted();
    let done = door.finish(token, Lend::roomy());
    assert_eq!(done.flags & YIELD_MORE, 0, "drained");
    door.poke(move |inst| {
        assert!(
            !inst.queues().contains_key(&token),
            "the door's queue is gone"
        );
        assert!(!inst.framer.holds(token), "the framer's state is gone");
    });

    let token = door.accepted();
    let first = door.finish(token, Lend::new(1, 64, 4, 1));
    assert_ne!(first.flags & YIELD_MORE, 0, "the close is still owed");
    door.poke(move |inst| {
        assert!(inst.queues().contains_key(&token), "the backlog is kept");
    });
    let rest = door.finish(token, Lend::roomy());
    assert_eq!(rest.flags & YIELD_MORE, 0);
    assert!(!rest.wire.is_empty(), "the rest of the close went out");
    door.poke(move |inst| {
        assert!(!inst.queues().contains_key(&token), "gone once drained");
    });
    door.shut();
}

/// Only a dial's opening is marked secret through the door.
#[test]
fn only_a_dials_opening_is_marked_secret_through_the_door() {
    let mut door = Door::open();
    let (opened, token) = door.begin(
        SIDE_DIAL,
        "ws://svc.test/x",
        &[(b"authorization", b"Bearer sk-door-secret")],
        Lend::new(16, 64, 4, 1),
    );
    assert_ne!(opened.flags & YIELD_MORE, 0, "most of the request is owed");
    door.poke(move |inst| {
        let slot = inst.queues().get(&token).cloned().expect("a queue");
        let owed = slot.lock().expect("unpoisoned");
        assert!(owed.secret > owed.wire_at, "the owed opening is marked");
        assert_eq!(owed.secret, owed.wire.len(), "all of it");
    });
    let mut request = opened.wire;
    loop {
        let more = door.ingest(token, &[], false, Lend::new(16, 64, 4, 1));
        request.extend_from_slice(&more.wire);
        if more.flags & YIELD_MORE == 0 {
            break;
        }
    }
    door.ingest(token, &switching(&request), false, Lend::roomy());
    let sent = door.emit(token, &[0x5A; 64], Lend::new(4, 64, 4, 1));
    assert_ne!(sent.flags & YIELD_MORE, 0, "most of the message is owed");
    door.poke(move |inst| {
        let slot = inst.queues().get(&token).cloned().expect("a queue");
        let owed = slot.lock().expect("unpoisoned");
        assert!(!owed.wire_owed().is_empty());
        assert_eq!(owed.secret, 0, "a message is never marked");
    });
    door.shut();
}

/// A dialed response head's reason reaches the host's head slots.
#[test]
fn a_dialled_heads_reason_reaches_the_head_slots() {
    let mut door = Door::open();
    let (_, token) = door.begin(SIDE_DIAL, "ws://svc.test/x", &[], Lend::roomy());
    let heard = door.ingest(
        token,
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        false,
        Lend::roomy(),
    );
    assert_eq!(heard.reasons, [b"Unauthorized".to_vec()]);
    assert_ne!(heard.pieces[0].1 & PIECE_FIELDS, 0, "beside the head");
    door.shut();
}

/// A head's reason phrase that finds the host's head slots taken is deferred, not dropped.
#[test]
fn a_second_heads_reason_is_deferred_when_the_head_slots_are_taken() {
    let mut door = Door::open();
    let (_, token) = door.begin(SIDE_DIAL, "ws://svc.test/x", &[], Lend::roomy());
    let lend = Lend::new(64 * 1024, 64 * 1024, 16, 1);
    let mut heard = door.ingest(
        token,
        b"HTTP/1.1 103 Early Hints\r\nX-Hint: yes\r\n\r\nHTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
        false,
        lend,
    );
    let mut reasons = heard.reasons.clone();
    for _ in 0..8 {
        if heard.flags & YIELD_MORE == 0 {
            break;
        }
        heard = door.ingest(token, &[], false, lend);
        reasons.extend(heard.reasons.clone());
    }
    assert_eq!(reasons, [b"Early Hints".to_vec(), b"Unauthorized".to_vec()]);
    door.shut();
}

/// An opening buffer is freed and wiped.
#[test]
fn an_opening_buffer_is_freed_and_wiped_on_linux() {
    use crate::faults_tests::freed_wiped;
    const SECRET: &[u8] = b"Bearer sk-wipe-me";
    let mut owed = Owed::default();
    owed.push(SECRET, true);
    let (at, len) = (owed.wire.as_ptr(), owed.wire.len());
    let big = vec![0x22; 4 * owed.wire.capacity()];
    assert_eq!(
        freed_wiped(at, len, SECRET, || owed.push(&big, false)),
        Some(true),
        "the outgrown buffer is freed, and wiped before it is"
    );
    let (at, len) = (owed.wire.as_ptr(), owed.wire.len());
    assert_eq!(
        freed_wiped(at, len, SECRET, || drop(owed)),
        Some(true),
        "the buffer is freed with the queue, and wiped before it is"
    );
}

/// A failed piece too big for the room left behind other bytes waits for a fill of its own, and is
/// cut to that fill's room.
#[test]
fn a_failed_piece_too_big_for_the_room_left_waits_for_a_fill_of_its_own() {
    let mut door = Door::open();
    let mut run = |owed: &mut Owed| {
        let o = door.fill(owed, Lend::new(0, 10, 4, 1));
        let lens: Vec<_> = o.pieces.iter().map(|(bytes, _)| bytes.len()).collect();
        (lens, o.frame)
    };
    let mut owed = Owed::default();
    owed.pieces
        .push_back(Piece::plain(1, b"0123".to_vec(), true));
    let mut failed = Piece::plain(1, vec![b'x'; 20], true);
    failed.failed = true;
    owed.pieces.push_back(failed);
    let (lens, _) = run(&mut owed);
    assert_eq!(lens, [4], "only the first piece went");
    assert_eq!(owed.pieces.len(), 1);
    let (lens, frame) = run(&mut owed);
    assert_eq!(lens, [10], "the failed piece is cut to the room");
    assert_eq!(frame, vec![b'x'; 10]);
    door.shut();
}

/// The text a client sends, and its frame, masked.
const TEXT: &[u8; 32] = b"a text message of thirty-two b..";

fn text_frame() -> Vec<u8> {
    let key = [0x37, 0xfa, 0x21, 0x3d];
    let mut f = vec![0x81, 0x80 | 32];
    f.extend_from_slice(&key);
    f.extend(TEXT.iter().enumerate().map(|(k, b)| b ^ key[k % 4]));
    f
}

/// An in-memory socket for the protocol library alone, read and written as the framer's pipe is.
#[derive(Default)]
struct Socket {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
}

impl std::io::Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.inbound.is_empty() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.inbound.len());
        for (slot, b) in buf.iter_mut().zip(self.inbound.drain(..n)) {
            *slot = b;
        }
        Ok(n)
    }
}

impl std::io::Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Steady-state framing adds no allocation of its own per message: the door's INGEST and EMIT
/// bodies (its slot logic and the framer) allocate no more per message than the protocol library
/// does, measured against the bare INGEST in the same run.
#[test]
fn a_steady_framing_adds_no_allocation_of_its_own_per_message() {
    use crate::faults_tests::per_call;
    use tungstenite::protocol::Role;
    use tungstenite::{Bytes, Message, WebSocket};
    let mut ws = WebSocket::from_raw_socket(Socket::default(), Role::Server, None);
    let frame = text_frame();
    let library_in = per_call(&mut ws, &mut |ws| {
        ws.get_mut().inbound.extend(&frame);
        assert!(matches!(ws.read(), Ok(Message::Text(_))));
        assert!(ws.read().is_err(), "nothing more yet");
        ws.flush().expect("nothing owed");
    });
    let message = [7_u8; 32];
    let library_out = per_call(&mut ws, &mut |ws| {
        ws.send(Message::Binary(Bytes::copy_from_slice(&message)))
            .expect("the library sends");
        ws.get_mut().outbound.clear();
    });

    let mut door = Door::open();
    let token = door.accepted();
    // The roomy host's sink: every answer fits in one call.
    let roomy = Lend::new(64 * 1024, 64 * 1024, 64, 0);

    let crossing = door.slot_allocs(|d| {
        let o = d.ingest(token, &[], false, roomy);
        assert_eq!(o.outcome, Outcome::Ready);
        assert_eq!(o.flags & YIELD_MORE, 0, "a roomy sink holds it all");
        assert_eq!(o.pieces.len(), 0);
    });
    let inbound = door.slot_allocs(|d| {
        let o = d.ingest(token, &frame, false, roomy);
        assert_eq!(o.outcome, Outcome::Ready);
        assert_eq!(o.flags & YIELD_MORE, 0, "a roomy sink holds it all");
        assert_eq!(o.pieces.len(), 1, "one message, one piece");
        assert_eq!(&o.frame[..32], TEXT);
    });
    let outbound = door.slot_allocs(|d| {
        let o = d.emit(token, &message, roomy);
        assert_eq!(o.outcome, Outcome::Ready);
        assert_eq!(o.flags & YIELD_MORE, 0, "a roomy sink holds it all");
        assert!(o.wire.len() > 32, "the message goes out");
    });
    door.shut();
    println!(
        "PROOF allocations per call: crossing {crossing}; ingest {inbound} (library {library_in}); \
         emit {outbound} (library {library_out})"
    );
    let slack = 0.1;
    assert!(
        inbound <= crossing + library_in + slack,
        "an inbound message costs {inbound} allocations; the crossing {crossing} and the library {library_in}"
    );
    assert!(
        outbound <= crossing + library_out + slack,
        "an outbound message costs {outbound} allocations; the crossing {crossing} and the library {library_out}"
    );
}

#[test]
fn the_door_advertises_the_shared_adopted_session_capability() {
    let stated = rendering::read(&rendering_of(crate::door::door).expect("the door states itself"))
        .expect("a readable Statement");
    let bytes: &[u8] = &stated.extensions.bytes;
    assert_eq!(
        extensions::get(bytes, EXT_ADOPTED_SESSION),
        Some(SUPPORT_ADOPTED_SESSION)
    );
}

fn awaiting() -> Owed {
    let mut owed = Owed::default();
    owed.prewire = Prewire::Awaiting;
    owed
}

/// `HttpAnswer::head` with its wire collected into a fresh buffer, for assertions.
fn head_vec(status: u32, block: &[u8], end: bool) -> Result<(HttpAnswer, Vec<u8>), TransportError> {
    let mut wire = Vec::new();
    let answer = HttpAnswer::head(status, block, end, &mut wire)?;
    Ok((answer, wire))
}

/// `HttpAnswer::body` with its wire collected into a fresh buffer, for assertions.
trait BodyVec {
    fn body_vec(
        &mut self,
        bytes: &[u8],
        end: bool,
        trailers: bool,
    ) -> Result<Vec<u8>, TransportError>;
}

impl BodyVec for HttpAnswer {
    fn body_vec(
        &mut self,
        bytes: &[u8],
        end: bool,
        trailers: bool,
    ) -> Result<Vec<u8>, TransportError> {
        let mut wire = Vec::new();
        self.body(bytes, end, trailers, &mut wire)?;
        Ok(wire)
    }
}

fn is_framing<T>(result: Result<T, TransportError>) -> bool {
    matches!(result, Err(TransportError::Framing))
}

#[test]
fn an_http_answer_head_refuses_every_framing_it_cannot_state() {
    for (status, block, end) in [
        (200, &b"x-a: b"[..], false),
        (200, b"content-length: abc\r\n", false),
        (200, b"content-length: \r\n", false),
        (200, b"content-length: 1\r\ncontent-length: 2\r\n", false),
        (200, b"transfer-encoding: gzip\r\n", false),
        (
            200,
            b"transfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n",
            false,
        ),
        (
            200,
            b"content-length: 1\r\ntransfer-encoding: chunked\r\n",
            false,
        ),
        (200, b"content-length: 1\r\ntrailer: x\r\n", false),
        (204, b"content-length: 0\r\n", false),
        (204, b"transfer-encoding: chunked\r\n", false),
        (200, b"content-length: 3\r\n", true),
    ] {
        assert!(
            is_framing(head_vec(status, block, end)),
            "{status} {:?}",
            String::from_utf8_lossy(block)
        );
    }
}

#[test]
fn an_http_answer_head_states_chunking_and_ends_it_with_the_head() {
    let (answer, wire) = head_vec(200, b"transfer-encoding: chunked\r\n", true).unwrap();
    assert!(answer.chunked);
    assert_eq!(
        wire,
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    let (answer, wire) = head_vec(429, b"trailer: x-final\r\n", false).unwrap();
    assert!(answer.chunked);
    assert!(wire.ends_with(b"trailer: x-final\r\ntransfer-encoding: chunked\r\n\r\n"));
    let (answer, wire) = head_vec(304, b"content-length: 7\r\n", true).unwrap();
    assert!(answer.bodyless);
    assert_eq!(
        wire,
        b"HTTP/1.1 304 Not Modified\r\ncontent-length: 7\r\n\r\n"
    );
}

#[test]
fn an_http_answer_body_keeps_to_its_declared_framing() {
    let (mut bodyless, _) = head_vec(304, b"", false).unwrap();
    assert_eq!(bodyless.body_vec(b"", false, false).unwrap(), b"");
    assert!(is_framing(bodyless.body_vec(b"x", false, false)));
    assert!(is_framing(bodyless.body_vec(b"", true, true)));

    let (mut plain, _) = head_vec(200, b"content-length: 3\r\n", false).unwrap();
    assert!(
        is_framing(plain.body_vec(b"", true, true)),
        "trailers need chunking"
    );
    assert!(
        is_framing(plain.body_vec(b"four", false, false)),
        "past its length"
    );
    assert_eq!(plain.body_vec(b"ab", false, false).unwrap(), b"ab");
    assert!(is_framing(plain.body_vec(b"", true, false)), "ended short");
    assert_eq!(plain.body_vec(b"c", true, false).unwrap(), b"c");

    let (mut chunked, _) = head_vec(200, b"transfer-encoding: chunked\r\n", false).unwrap();
    assert!(
        is_framing(chunked.body_vec(b"x: y\r\n", false, true)),
        "not at the end"
    );
    assert!(is_framing(chunked.body_vec(
        b"connection: close\r\n",
        true,
        true
    )));
    assert!(is_framing(chunked.body_vec(
        b"Content-Length: 1\r\n",
        true,
        true
    )));
    assert!(
        is_framing(chunked.body_vec(b"bad", true, true)),
        "not a field block"
    );
    assert_eq!(chunked.body_vec(b"", false, false).unwrap(), b"");
    assert_eq!(
        chunked.body_vec(b"slow", true, false).unwrap(),
        b"4\r\nslow\r\n0\r\n\r\n"
    );
    assert_eq!(chunked.body_vec(b"", true, false).unwrap(), b"0\r\n\r\n");
    assert_eq!(
        chunked.body_vec(b"x-final: 1\r\n", true, true).unwrap(),
        b"0\r\nx-final: 1\r\n\r\n"
    );
}

#[test]
fn prewire_emit_state_machine_refuses_what_its_state_cannot_take() {
    let framer = WsFramer::new(0);
    let legacy = |status, flags| {
        Owed::default()
            .prewire_emit(&framer, 1, status, b"", false, flags)
            .unwrap()
    };
    assert!(!legacy(0, 0), "a legacy framing is left to the machine");

    let mut owed = awaiting();
    assert!(owed.prewire_emit(&framer, 1, 0, b"", false, 0).unwrap());
    assert!(owed.wire_owed().is_empty() && owed.pieces.is_empty());
    assert!(is_framing(owed.prewire_emit(&framer, 1, 0, b"x", false, 0)));
    assert!(is_framing(owed.prewire_emit(&framer, 1, 0, b"", true, 0)));
    assert!(is_framing(owed.prewire_emit(
        &framer,
        1,
        0,
        b"",
        false,
        EMIT_TRAILERS
    )));
    assert!(
        is_framing(owed.prewire_emit(&framer, 1, 401, b"", true, EMIT_TEXT)),
        "an HTTP head states no message flags"
    );
    assert!(
        is_framing(owed.prewire_emit(&framer, 1, 101, b"", true, 0)),
        "no acceptance marker or handshake to commit"
    );
    owed.prewire = Prewire::Committed;
    assert!(
        is_framing(owed.prewire_emit(&framer, 1, 401, b"", true, 0)),
        "a committed upgrade cannot become an HTTP answer"
    );
}

#[test]
fn an_http_answer_discards_the_held_upgrade_and_ends_exactly_once() {
    let framer = WsFramer::new(0);
    let mut owed = awaiting();
    owed.push(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", false);
    let mut held = Piece::plain(0, b"private".to_vec(), true);
    held.reason = Some(b"private-reason".to_vec());
    owed.pieces.push_back(held);
    assert!(owed
        .prewire_emit(&framer, 1, 401, b"content-length: 2\r\n", false, 0)
        .unwrap());
    assert!(owed.pieces.is_empty(), "the held pieces are discarded");
    assert_eq!(
        owed.wire_owed(),
        b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\n\r\n"
    );
    assert!(!owed.ended);
    assert!(is_framing(
        owed.prewire_emit(&framer, 1, 403, b"", false, 0)
    ));
    assert!(is_framing(
        owed.prewire_emit(&framer, 1, 0, b"no", false, EMIT_TEXT)
    ));
    assert!(owed.prewire_emit(&framer, 1, 0, b"no", true, 0).unwrap());
    assert!(owed.ended);
    assert!(is_framing(
        owed.prewire_emit(&framer, 1, 0, b"more", false, 0)
    ));
    assert!(is_framing(owed.prewire_emit(&framer, 1, 0, b"", true, 0)));
}

#[test]
fn a_kept_piece_buffer_pool_never_holds_more_than_its_cap() {
    let mut owed = Owed::default();
    for _ in 0..SPARE_MAX + 4 {
        owed.recycle(vec![1, 2, 3]);
    }
    assert_eq!(owed.spare.len(), SPARE_MAX);
}

#[test]
fn a_framed_head_with_no_stated_class_reaches_the_piece_with_no_class() {
    use crate::frame::FramerOut as _;
    let mut owed = Owed::default();
    let mut collect = Collect {
        owed: &mut owed,
        now: HostTime::default(),
        opening: false,
        direct: None,
    };
    collect.frame(Framed {
        status_code: Some(200),
        status: None,
        ..Framed::plain(StreamId(0), b"x: y\r\n", true)
    });
    collect.frame(Framed {
        status_code: Some(502),
        status: Some(WireStatusClass::FarEndFault),
        ..Framed::plain(StreamId(0), b"", true)
    });
    assert_eq!(owed.pieces[0].status, Some((200, STATUS_NONE)));
    assert_eq!(owed.pieces[1].status, Some((502, STATUS_FAR_END_FAULT)));
}

#[test]
fn begin_and_adopt_refuse_a_side_that_is_neither_accept_nor_dial() {
    let mut door = Door::open();
    let (begun, _) = door.begin(99, "", &[], Lend::roomy());
    assert_eq!(begun.outcome, Outcome::Failed);
    let (adopted, _) = {
        let mut i = Loans::<AdoptIn>::new();
        let mut keys = None;
        i.side(99).sink(|s| keys = Some(Lend::roomy().sink(s)));
        let _keys = keys.expect("the sink was built");
        match door.t.call::<{ slot::ADOPT }>(i) {
            Called::Ready(a) => (a.outcome(), a.get(|o| o.framing)),
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a framer answered SHORT");
            }
        }
    };
    assert_eq!(adopted, Outcome::Failed);
    door.shut();
}

#[test]
fn encode_refuses_a_message_larger_than_the_wire_buffer_and_otherwise_copies_it() {
    let mut door = Door::open();
    let mut encode = |body: &[u8], wire: usize| {
        let l = Lend::new(wire, 64, 1, 0);
        let mut i = Loans::<busbar_contract::abi::transport::EncodeIn>::new();
        let mut keys = None;
        i.body(body);
        i.sink(|s| keys = Some(l.sink(s)));
        let keys = keys.expect("the sink was built");
        match door.t.call::<{ slot::ENCODE }>(i) {
            Called::Ready(a) => (
                a.outcome(),
                a.get(|o| o.yielded.wire_len),
                a.read(&keys.wire).to_vec(),
            ),
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a framer answered SHORT");
            }
        }
    };
    let (outcome, _, _) = encode(b"0123456789", 4);
    assert_eq!(outcome, Outcome::Failed);
    let (outcome, len, wire) = encode(b"0123456789", 16);
    assert_eq!(outcome, Outcome::Ready);
    assert_eq!(len, 10);
    assert_eq!(&wire[..10], b"0123456789");
    door.shut();
}

#[test]
fn locate_refuses_a_target_that_is_not_text() {
    let mut door = Door::open();
    let mut i = Loans::<busbar_contract::abi::transport::LocateIn>::new();
    let bad = [0xff_u8, 0xfe];
    i.target(bad);
    let r = match door.t.call::<{ slot::LOCATE }>(i) {
        Called::Ready(a) => a.outcome(),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a locate answered SHORT");
        }
    };
    assert_eq!(r, Outcome::Failed);
    door.shut();
}
