// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `ws` DOOR, ON THE TRANSPORT KIND'S TABLE: the linked door, opened through the plugin test
//! facade's host (core's real admission and dispatcher, SDK-SAFE-TEST-HOST 3.1-3.4), every op a
//! dispatcher crossing with its `in` built by the facade's loans, with no `unsafe`. The cases the
//! facade cannot cross (a lifecycle slot, an op on no instance, a LOCATE before OPEN, a SHORT
//! answer read back) are in `door_raw.rs`.

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::mechanism::door::DoorFn;
use busbar_contract::abi::mechanism::rendering;
use busbar_contract::abi::transport::check::{check_framer, check_framer_fields};
use busbar_contract::abi::transport::fields::lines;
use busbar_contract::abi::transport::{
    slot, AdoptIn, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, FramerYield,
    IngestIn, RefuseIn, CLOSE_NORMAL, EMIT_TEXT, EMIT_TRAILERS, PIECE_CONTINUED, PIECE_END,
    PIECE_END_OF_FRAME, PIECE_FIELDS, PIECE_HAS_CODE, PIECE_STREAM_FAILED, PIECE_TEXT, SIDE_ACCEPT,
    SIDE_DIAL, STATUS_SUCCESS, YIELD_ENDED, YIELD_MORE,
};
use busbar_plugin_test::{rendering_of, zeroed, Buf, Called, Image, Loans, Opened, Transport};
use tungstenite::handshake::derive_accept_key;

/// One end: its framing, and everything it has said so far.
#[derive(Default)]
struct End {
    framing: u64,
    wire: Vec<u8>,
    frames: Vec<(Vec<u8>, bool)>,
    /// Per frame in `frames`: every piece of it carried `PIECE_TEXT`.
    text: Vec<bool>,
    /// The stream ended whole (`PIECE_END`).
    stream_end: bool,
    /// Each piece that ended the stream FAILED (`PIECE_STREAM_FAILED`): its bytes, the reason.
    failures: Vec<Vec<u8>>,
    ended: bool,
    /// Each field block it heard (`PIECE_FIELDS`), never a message: its bytes, reassembled across
    /// pieces, the code and class its pieces stated (`PIECE_HAS_CODE`), whether it is whole, and
    /// how many pieces carried it.
    heads: Vec<Head>,
    /// Every piece it heard, in order: `true` = a field block's.
    order: Vec<bool>,
}

/// One field block as the host heard it.
#[derive(Debug, Default)]
struct Head {
    block: Vec<u8>,
    code: Option<u32>,
    class: u8,
    whole: bool,
    pieces: usize,
    /// The wait its piece stated (`PIECE_HAS_RETRY_AFTER`).
    retry_after: Option<u64>,
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// One framer op's answer, copied out of the crossing: its outcome, the door's error text, its
/// `out`'s yield and framing, and what its sink's buffers hold up to the lengths the yield states.
struct Answered {
    outcome: Outcome,
    error: Option<Vec<u8>>,
    yielded: FramerYield,
    framing: u64,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
}

impl Answered {
    /// The `out` the kind's checks read: its yield and framing (its head is the host's).
    fn out(&self) -> FramerOut {
        let mut out: FramerOut = zeroed();
        out.yielded = self.yielded;
        out.framing = self.framing;
        out
    }
}

struct Host {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _core: busbar_plugin_test::Host,
    caps: (usize, usize, usize),
    /// Every frame byte either end answered, in order: the re-call comparison reads it.
    log: Vec<u8>,
}

impl Host {
    fn open(door: DoorFn, caps: (usize, usize, usize)) -> Self {
        let core = busbar_plugin_test::Host::new(busbar_contract::services::test_caller_binding());
        let t = core
            .open(Image::<Transport>::linked(door), "ws-door", b"")
            .unwrap_or_else(|e| panic!("the door opens: {e:?}"));
        Self {
            t,
            _core: core,
            caps,
            log: Vec::new(),
        }
    }

    /// Lends the host's sink, its buffers `caps` (wire, frame, pieces) long, to one crossing.
    fn lend(caps: (usize, usize, usize), s: &mut Loans<FramerSink>) -> Keys {
        let keys = Keys {
            wire: s.wire(caps.0),
            frame: s.frame(caps.1),
            pieces: s.pieces(caps.2),
        };
        s.now_monotonic_ns(3_000_000_000)
            .now_unix_ns(1_790_000_000_000_000_000);
        keys
    }

    /// One crossing's answer, copied out. A framer never answers SHORT.
    fn answered<In>(called: Called<'_, In, FramerOut>, keys: &Keys) -> Answered {
        let a = match called {
            Called::Ready(a) => a,
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a framer answered SHORT");
            }
        };
        let y = a.get(|o| o.yielded);
        let wire = a.read(&keys.wire);
        let frame = a.read(&keys.frame);
        let pieces = a.read(&keys.pieces);
        Answered {
            outcome: a.outcome(),
            error: a.error().map(<[u8]>::to_vec),
            yielded: y,
            framing: a.get(|o| o.framing),
            wire: wire[..(y.wire_len as usize).min(wire.len())].to_vec(),
            frame: frame[..(y.frame_len as usize).min(frame.len())].to_vec(),
            pieces: pieces[..(y.pieces_len as usize).min(pieces.len())].to_vec(),
        }
    }

    /// Take an answer into `end`; `true` = it asked to be called again.
    fn take(&mut self, r: Outcome, o: &Answered, end: &mut End) -> bool {
        assert_eq!(r, Outcome::Ready);
        check_framer(
            r,
            &o.out(),
            &o.pieces,
            self.caps.0 as u64,
            self.caps.1 as u64,
            self.caps.2 as u64,
        )
        .expect("the answer passes the kind's check");
        check_framer_fields(&o.pieces, &o.frame).expect("no field block carries a pseudo-field");
        end.wire.extend_from_slice(&o.wire);
        for p in &o.pieces {
            let b = &o.frame[p.offset as usize..(p.offset + p.len) as usize];
            self.log.extend_from_slice(b);
            if p.flags & PIECE_STREAM_FAILED != 0 {
                end.failures.push(b.to_vec());
                continue;
            }

            if p.flags & PIECE_END != 0 {
                end.stream_end = true;
                continue;
            }
            end.order.push(p.flags & PIECE_FIELDS != 0);

            if p.flags & PIECE_FIELDS != 0 {
                let open = matches!(end.heads.last(), Some(h) if !h.whole);
                assert!(
                    open || p.flags & PIECE_CONTINUED == 0,
                    "only a piece of an open block continues a line"
                );
                if !open {
                    end.heads.push(Head::default());
                }
                let head = end.heads.last_mut().expect("a head");
                head.block.extend_from_slice(b);
                head.pieces += 1;
                if p.flags & PIECE_HAS_CODE != 0 {
                    head.code = Some(p.code);
                    head.class = p.status_class;
                }
                if p.flags & busbar_contract::abi::transport::PIECE_HAS_RETRY_AFTER != 0 {
                    head.retry_after = Some(p.retry_after_secs);
                }
                head.whole = p.flags & PIECE_END_OF_FRAME != 0;
                continue;
            }
            match end.frames.last_mut() {
                Some((open, false)) => open.extend_from_slice(b),
                _ => {
                    end.frames.push((b.to_vec(), false));
                    end.text.push(true);
                }
            }
            *end.text.last_mut().expect("a frame") &= p.flags & PIECE_TEXT != 0;
            if p.flags & PIECE_END_OF_FRAME != 0 {
                end.frames.last_mut().expect("a frame").1 = true;
            }
        }
        end.ended |= o.yielded.flags & YIELD_ENDED != 0;
        o.yielded.flags & YIELD_MORE != 0
    }

    /// One `begin` on `side`, `target` (`None`: none lent) and opening `fields` (name, value)
    /// lent: the answer.
    fn begin_answer(
        &mut self,
        side: u32,
        target: Option<&[u8]>,
        fields: &[(&[u8], &[u8])],
    ) -> (Outcome, Answered) {
        let caps = self.caps;
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(side)
            .scheme(busbar_contract::abi::host::service::SCHEME_PLAIN)
            .sink(|s| keys = Some(Self::lend(caps, s)));
        if let Some(target) = target {
            i.target(target);
        }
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
        let o = Self::answered(self.t.call::<{ slot::BEGIN }>(i), &keys);
        (o.outcome, o)
    }

    fn begin(&mut self, side: u32, target: &'static str) -> End {
        let mut end = End::default();
        let (r, o) = self.begin_answer(side, Some(target.as_bytes()), &[]);
        end.framing = o.framing;
        let more = self.take(r, &o, &mut end);
        self.again(more, &mut end);
        end
    }

    /// One `ingest` on `framing` of `bytes` (none lent when empty): the answer.
    fn ingest(&mut self, framing: u64, bytes: &[u8]) -> (Outcome, Answered) {
        let caps = self.caps;
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(framing)
            .sink(|s| keys = Some(Self::lend(caps, s)));
        if !bytes.is_empty() {
            i.bytes(bytes);
        }
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::INGEST }>(i), &keys);
        (o.outcome, o)
    }

    /// The `YIELD_MORE` re-call: an `ingest` with no new bytes, until the framing has said it all.
    fn again(&mut self, mut more: bool, end: &mut End) {
        let mut calls = 0;
        while more {
            calls += 1;
            assert!(calls < 100_000, "a re-call never ran dry");
            let (r, o) = self.ingest(end.framing, &[]);
            more = self.take(r, &o, end);
        }
    }

    /// Carry what `from` has written to `to`.
    fn carry(&mut self, from: &mut End, to: &mut End) {
        let bytes = std::mem::take(&mut from.wire);
        self.hear(to, &bytes);
    }

    /// `to` ingests `bytes` off its wire.
    fn hear(&mut self, to: &mut End, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let (r, o) = self.ingest(to.framing, bytes);
        let more = self.take(r, &o, to);
        self.again(more, to);
    }

    fn say(&mut self, end: &mut End, message: &'static str) {
        let r = self.emit(end, message.as_bytes(), 0);
        let more = self.take(r.0, &r.1, end);
        self.again(more, end);
    }

    /// One whole message from `end`, its `EmitIn::flags` as given; the answer.
    fn emit(&mut self, end: &End, message: &[u8], flags: u32) -> (Outcome, Answered) {
        self.emit_piece(end, message, flags, true)
    }

    fn emit_piece(
        &mut self,
        end: &End,
        message: &[u8],
        flags: u32,
        whole: bool,
    ) -> (Outcome, Answered) {
        let caps = self.caps;
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .end_of_frame(u32::from(whole))
            .flags(flags)
            .sink(|s| keys = Some(Self::lend(caps, s)));
        i.bytes(message);
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::EMIT }>(i), &keys);
        (o.outcome, o)
    }

    /// One `refuse` on `framing`, its body `bytes` (none lent when empty): the answer.
    fn refuse(&mut self, framing: u64, bytes: &[u8]) -> (Outcome, Answered) {
        let caps = self.caps;
        let mut i = Loans::<RefuseIn>::new();
        let mut keys = None;
        i.framing(framing)
            .sink(|s| keys = Some(Self::lend(caps, s)));
        if !bytes.is_empty() {
            i.bytes(bytes);
        }
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::REFUSE }>(i), &keys);
        (o.outcome, o)
    }

    /// One `adopt` on `side` of a connection whose `leftover` bytes are lent: the answer.
    fn adopt(&mut self, side: u32, leftover: &[u8]) -> (Outcome, Answered) {
        let caps = self.caps;
        let mut i = Loans::<AdoptIn>::new();
        let mut keys = None;
        i.side(side).sink(|s| keys = Some(Self::lend(caps, s)));
        i.leftover(leftover);
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::ADOPT }>(i), &keys);
        (o.outcome, o)
    }

    fn finish(&mut self, end: &mut End) {
        let caps = self.caps;
        let mut i = Loans::<FinishIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .reason(CLOSE_NORMAL)
            .sink(|s| keys = Some(Self::lend(caps, s)));
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::FINISH }>(i), &keys);
        let more = self.take(o.outcome, &o, end);
        self.again(more, end);
    }

    /// Closes the instance: the facade's host runs CLOSE as the instance drops.
    fn close(self) {
        drop(self);
    }
}

fn texts(e: &End) -> Vec<String> {
    e.frames
        .iter()
        .filter(|(b, whole)| *whole && !b.is_empty())
        .map(|(b, _)| String::from_utf8_lossy(b).into_owned())
        .collect()
}

/// The whole exchange; answers every frame byte either end said, for the re-call comparison.
fn exchange(label: &str, ops: DoorFn, caps: (usize, usize, usize)) -> Vec<u8> {
    let mut host = Host::open(ops, caps);
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    assert!(
        String::from_utf8_lossy(&dial.wire).starts_with("GET /stream HTTP/1.1\r\n"),
        "a dialled framing opens with the upgrade request"
    );
    host.carry(&mut dial, &mut accept);
    assert!(String::from_utf8_lossy(&accept.wire).starts_with("HTTP/1.1 101"));
    host.carry(&mut accept, &mut dial);
    host.say(&mut dial, "hello");
    host.carry(&mut dial, &mut accept);
    host.say(&mut accept, "world");
    host.carry(&mut accept, &mut dial);
    println!(
        "PROOF {label}: accepted end heard {:?}, dialled end heard {:?}",
        texts(&accept),
        texts(&dial)
    );
    assert_eq!(texts(&accept), ["hello"]);
    assert_eq!(texts(&dial), ["world"]);
    host.finish(&mut dial);
    host.carry(&mut dial, &mut accept);
    println!(
        "PROOF {label}: after the dialled end's close the accepted end's stream ended={} connection ended={}",
        accept.stream_end,
        accept.ended
    );
    assert!(
        accept.stream_end,
        "the stream ends with its PIECE_END piece"
    );
    assert!(accept.ended, "and the connection with YIELD_ENDED");
    let log = host.log.clone();
    host.close();
    log
}

/// One client message as the wire carries it: FIN, `opcode`, masked with the all-zero key (so the
/// payload is its own masking), a payload under 126 bytes.
fn client_message(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut m = vec![0x80 | opcode, 0x80 | payload.len() as u8, 0, 0, 0, 0];
    m.extend_from_slice(payload);
    m
}

/// Text and binary messages retain their kind on every piece.
fn text_and_binary(label: &str, ops: DoorFn, caps: (usize, usize, usize)) {
    let mut host = Host::open(ops, caps);
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    host.hear(&mut accept, &client_message(0x1, b"{\"t\":1}"));
    host.hear(&mut accept, &client_message(0x2, b"\x01\x02\x03"));
    println!(
        "PROOF {label}: frames {:?} text {:?}",
        accept.frames, accept.text
    );
    assert_eq!(
        accept.frames,
        [
            (b"{\"t\":1}".to_vec(), true),
            (b"\x01\x02\x03".to_vec(), true)
        ]
    );
    assert_eq!(
        accept.text,
        [true, false],
        "the text message arrives as text, the binary one as binary"
    );
    host.close();
}

/// Emitting with `EMIT_TEXT` writes a message with the text opcode.
fn written_as_text(label: &str, ops: DoorFn, caps: (usize, usize, usize)) {
    let mut host = Host::open(ops, caps);
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    for (message, flags) in [(&b"{\"t\":1}"[..], EMIT_TEXT), (&b"\x01\x02"[..], 0)] {
        let (r, o) = host.emit(&dial, message, flags);
        let more = host.take(r, &o, &mut dial);
        host.again(more, &mut dial);
        host.carry(&mut dial, &mut accept);
    }
    println!(
        "PROOF {label}: heard {:?} text {:?}",
        accept.frames, accept.text
    );
    assert_eq!(
        accept.frames,
        [(b"{\"t\":1}".to_vec(), true), (b"\x01\x02".to_vec(), true)]
    );
    assert_eq!(accept.text, [true, false], "written as text, heard as text");
    let (r, o) = host.emit(&dial, b"\xff\xfe", EMIT_TEXT);
    assert_eq!(r, Outcome::Failed, "text that is not UTF-8 is refused");
    assert_eq!(o.yielded.wire_len, 0, "and nothing goes out");
    host.close();
}

#[test]
fn a_message_written_as_text_goes_out_as_text_through_the_door() {
    let ops = linked();
    written_as_text("linked roomy", ops, (64 * 1024, 64 * 1024, 64));
    written_as_text("linked tight", ops, (7, 3, 1));
}

#[test]
fn a_text_message_arrives_as_text_through_the_door() {
    let ops = linked();
    text_and_binary("linked roomy", ops, (64 * 1024, 64 * 1024, 64));
    text_and_binary("linked tight", ops, (7, 3, 1));
}

/// Unsupported neutral trailers and unknown bits refuse before altering the open message.
#[test]
fn unsupported_emit_flags_refuse_through_the_real_door_and_leave_the_session_usable() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    let (outcome, out) = host.emit_piece(&accept, b"prefix-", 0, false);
    assert_eq!(outcome, Outcome::Ready);
    assert_eq!(out.yielded.wire_len, 0);
    for flags in [EMIT_TRAILERS, EMIT_TRAILERS | EMIT_TEXT, 1 << 31] {
        let (outcome, out) = host.emit(&accept, b"x-final: value\r\n", flags);
        assert_eq!(outcome, Outcome::Refused);
        assert_eq!(out.yielded.wire_len, 0);
        assert_eq!(out.yielded.frame_len, 0);
        assert_eq!(out.yielded.pieces_len, 0);
    }
    for (payload, flags) in [(&b"binary"[..], 0), (&b"text"[..], EMIT_TEXT)] {
        let (outcome, out) = host.emit(&accept, payload, flags);
        let more = host.take(outcome, &out, &mut accept);
        host.again(more, &mut accept);
        host.carry(&mut accept, &mut dial);
    }
    assert_eq!(
        dial.frames,
        [(b"prefix-binary".to_vec(), true), (b"text".to_vec(), true)]
    );
    assert_eq!(dial.text, [false, true]);
    host.close();
}

/// The far end's switching answer to the upgrade request `request`, its own fields `extra` (each
/// `name: value\r\n`) after the handshake's.
fn switching(request: &[u8], extra: &str) -> Vec<u8> {
    let request = String::from_utf8_lossy(request);
    let key = request
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case("sec-websocket-key")
                .then(|| v.trim().to_string())
        })
        .expect("the upgrade request carries its key");
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nConnection: x-hop\r\n\
         Sec-WebSocket-Accept: {}\r\nX-Hop: dropped\r\n{extra}\r\n",
        derive_accept_key(key.as_bytes())
    )
    .into_bytes()
}

/// A silent upgrade still reports its response head through the host's head slots.
fn a_silent_upgrade_is_answered(label: &str, ops: DoorFn, caps: (usize, usize, usize)) {
    let mut host = Host::open(ops, caps);
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let answer = switching(
        &dial.wire,
        "X-Request-Id: req-101\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n",
    );
    dial.wire.clear();
    host.hear(&mut dial, &answer);
    println!(
        "PROOF {label}: the silent far end's 101 heard as heads {:?}, frames {:?}",
        dial.heads, dial.frames
    );
    assert_eq!(
        dial.heads.len(),
        1,
        "the switching response is handed up as the stream's head"
    );
    let head = &dial.heads[0];
    assert!(head.whole, "the head is one whole field block");
    assert_eq!(head.code, Some(101), "carrying the switching status");
    assert_eq!(
        head.class, STATUS_SUCCESS,
        "an upgrade answered is a success"
    );
    assert_eq!(
        lines(&head.block)
            .map(|(n, v)| (
                String::from_utf8_lossy(n).into_owned(),
                String::from_utf8_lossy(v).into_owned()
            ))
            .collect::<Vec<_>>(),
        [
            ("x-request-id".to_string(), "req-101".to_string()),
            ("set-cookie".to_string(), "a=1".to_string()),
            ("set-cookie".to_string(), "b=2".to_string()),
        ],
        "the far end's own fields, in its order; hop-by-hop and handshake fields dropped"
    );
    assert!(
        dial.frames.is_empty(),
        "no message arrived: the head is no message"
    );
    assert!(!dial.ended, "the connection carries on");

    let mut message = vec![0x81, 4];
    message.extend_from_slice(b"late");
    host.hear(&mut dial, &message);
    assert_eq!(texts(&dial), ["late"]);
    assert_eq!(dial.heads.len(), 1, "one head per stream");
    let first_message = dial.order.iter().position(|f| !f).expect("a message piece");
    assert!(
        dial.order[..first_message].iter().all(|f| *f),
        "the head precedes the first message: {:?}",
        dial.order
    );
    host.close();
}

#[test]
fn a_silent_far_end_that_answered_the_upgrade_is_answered_through_the_door() {
    let ops = linked();
    a_silent_upgrade_is_answered("linked roomy", ops, (64 * 1024, 64 * 1024, 64));

    a_silent_upgrade_is_answered("linked cut", ops, (64, 16, 1));
}

/// The accepting end's own switching answer, carried to the dialled end: its head crosses EMPTY
/// (every field of it hop-by-hop or the handshake's own), framed all the same, with its status.
#[test]
fn an_upgrade_answered_with_no_field_left_is_an_empty_head() {
    let ops = linked();
    for caps in [(64 * 1024, 64 * 1024, 64), (7, 3, 1)] {
        let mut host = Host::open(ops, caps);
        let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
        let mut accept = host.begin(SIDE_ACCEPT, "");
        host.carry(&mut dial, &mut accept);
        host.carry(&mut accept, &mut dial);
        assert_eq!(dial.heads.len(), 1, "{caps:?}: the head is handed up");
        let head = &dial.heads[0];
        assert!(head.whole && head.block.is_empty(), "{caps:?}: {head:?}");
        assert_eq!(head.pieces, 1, "{caps:?}: one empty fields piece");
        assert_eq!(head.code, Some(101), "{caps:?}");
        assert!(dial.frames.is_empty(), "{caps:?}: and no message");
        host.close();
    }
}

/// The linked door, as the facade's host admits it (`Image::linked`).
fn linked() -> DoorFn {
    busbar_transport_ws::door
}

#[test]
fn a_recalled_exchange_answers_nothing_twice_and_drops_nothing() {
    let l = linked();
    let roomy = exchange("linked roomy", l, (64 * 1024, 64 * 1024, 64));
    let tight = exchange("linked tight", l, (7, 3, 1));
    assert_eq!(
        roomy, tight,
        "a re-call answers nothing twice and drops nothing"
    );
}

/// One claim row as the door's Statement rendering carries it.
struct ClaimRow {
    selector_forms: Vec<u8>,
    egress_selector_forms: Vec<u8>,
    facts: Vec<Vec<u8>>,
    status_namespace: Vec<u8>,
    session: u8,
    session_bound: u8,
    unit0_trigger: u8,
    status_at: u8,
}

/// The transport kind tail's facts as the door's Statement rendering carries them, read up to its
/// claim rows.
struct StatedTail {
    facts: u32,
    composes_over: Vec<Vec<u8>>,
    claim_rows: Vec<ClaimRow>,
}

/// A reader of a rendered kind tail's facts (`abi::mechanism::rendering`'s `transport_tail`):
/// little-endian integers, a string as a `u32` length and its bytes, a list as a `u32` count and
/// its items.
struct TailFacts<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> TailFacts<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let s = self
            .b
            .get(self.at..self.at + n)
            .expect("the rendered tail holds its facts");
        self.at += n;
        s
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn u32(&mut self) -> u32 {
        let s = self.take(4);
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    fn str(&mut self) -> Vec<u8> {
        let n = self.u32() as usize;
        self.take(n).to_vec()
    }

    fn strs(&mut self) -> Vec<Vec<u8>> {
        let n = self.u32();
        (0..n).map(|_| self.str()).collect()
    }
}

/// The door's Statement, rendered and read back.
fn statement() -> rendering::Read {
    rendering::read(&rendering_of(busbar_transport_ws::door).expect("the door states itself"))
        .expect("a readable Statement")
}

/// The door's transport tail, read off its Statement rendering: role, framing, facts and handshake
/// steps, then its `composes_over` names and its claim rows.
fn stated_tail() -> StatedTail {
    let st = statement();
    let mut f = TailFacts {
        b: &st.kind_tail,
        at: 0,
    };
    let _role = f.u32();
    let _framing = f.u32();
    let facts = f.u32();
    let _handshake_max_steps = f.u32();
    let composes_over = f.strs();
    let n = f.u32();
    let claim_rows = (0..n)
        .map(|_| ClaimRow {
            selector_forms: f.str(),
            egress_selector_forms: f.str(),
            facts: f.strs(),
            status_namespace: f.str(),
            session: f.u8(),
            session_bound: f.u8(),
            unit0_trigger: f.u8(),
            status_at: f.u8(),
        })
        .collect();
    StatedTail {
        facts,
        composes_over,
        claim_rows,
    }
}

#[test]
fn the_ws_claim_opens_at_the_upgrade_and_composes_over_nothing() {
    use busbar_contract::abi::transport::UNIT0_UPGRADE;
    let tail = stated_tail();
    let rows = &tail.claim_rows;
    assert_eq!(rows.len(), 2, "one entry, two claims: `ws` and `wss`");
    assert!(rows.iter().all(|r| r.unit0_trigger == UNIT0_UPGRADE));
    assert_eq!(tail.composes_over.len(), 0);
}

/// The claims the door's Statement publishes: their names, and their rows in the transport tail,
/// read off the Statement's rendering (`rendering::read`, the kind tail's facts).
fn published_claims() -> (Vec<String>, Vec<ClaimRow>) {
    (statement().claims, stated_tail().claim_rows)
}

/// The transport claims both `ws` and `wss`, one row each.
#[test]
fn ws_claims_ws_and_wss() {
    let (names, rows) = published_claims();
    assert_eq!(names, ["ws", "wss"]);
    assert_eq!(rows.len(), names.len(), "one row per claim");
}

/// Every claim row states the transport's declaration (`meta.rs`, `claims.rs`): the ingress
/// selector forms, no egress forms, the facts it writes, a session that caches its principal, unit
/// 0 at the upgrade, and no status leg.
#[test]
fn every_claim_row_states_the_declaration() {
    use busbar_contract::abi::transport::UNIT0_UPGRADE;
    use busbar_contract::grammar::SelectorForm;
    use busbar_contract::transport::registry::facts as tfacts;
    const FORMS: &[SelectorForm] = &[
        SelectorForm::ExactPath,
        SelectorForm::PrefixOneLevel,
        SelectorForm::PathPattern,
        SelectorForm::PathSuffix,
        SelectorForm::PathContains,
        SelectorForm::HeaderExact,
        SelectorForm::HeaderPresent,
        SelectorForm::HeaderPrefix,
        SelectorForm::Sni,
        SelectorForm::Alpn,
        SelectorForm::Port,
    ];
    const N: usize = FORMS.len();
    let forms: [u8; N] = busbar_contract::abi::sdk::transport::form_codes(FORMS);
    let facts: Vec<&[u8]> = [tfacts::PATH, tfacts::PEER]
        .iter()
        .map(|f| f.as_bytes())
        .collect();
    let (_, rows) = published_claims();
    assert!(!rows.is_empty());
    for row in &rows {
        assert_eq!(row.selector_forms, forms, "selector forms");
        assert!(row.egress_selector_forms.is_empty(), "no egress forms");
        let stated: Vec<&[u8]> = row.facts.iter().map(Vec::as_slice).collect();
        assert_eq!(stated, facts, "transport facts");
        assert_eq!(
            row.session,
            u8::from(busbar_transport_ws::linked::SESSION),
            "session"
        );
        assert_eq!(row.session_bound, 1, "the session caches its principal");
        assert_eq!(
            row.unit0_trigger, UNIT0_UPGRADE,
            "unit 0 opens at the upgrade"
        );
        assert_eq!(row.status_at, 0, "no status leg");
        assert!(row.status_namespace.is_empty(), "no status numbering");
    }
}

/// A Statement string: `'static` plugin data of its stated length.
fn statement_text(s: &AbiStr) -> &'static [u8] {
    if s.len == 0 {
        return &[];
    }
    // SAFETY: the Statement's strings are `'static` plugin data of their stated length.
    unsafe { std::slice::from_raw_parts(s.ptr, s.len) }
}

/// The claims the door's Statement publishes: their names, and their rows in the transport tail.
/// Read here, raw, because the plugin test facade has no safe Statement view yet (moved from the
/// crate's unit tests; core ask in handoff p-ws).
fn published_claims() -> (
    Vec<String>,
    &'static [busbar_contract::abi::transport::Claim],
) {
    use busbar_contract::abi::transport::{Claim, TransportTail};
    // SAFETY: the actual door owns an immutable static Statement.
    let st = unsafe { *busbar_transport_ws::door().parts().statement };
    // SAFETY: the Statement's claim names are `claims_len` `'static` strings.
    let names: &'static [AbiStr] = unsafe { std::slice::from_raw_parts(st.claims, st.claims_len) };
    // SAFETY: the Statement's kind tail is this crate's `'static` `TransportTail`, and its claim
    // rows are `claim_rows_len` `'static` rows.
    let tail = unsafe { &*st.kind_tail.cast::<TransportTail>() };
    let rows: &'static [Claim] =
        unsafe { std::slice::from_raw_parts(tail.claim_rows, tail.claim_rows_len) };
    let names = names
        .iter()
        .map(|n| String::from_utf8_lossy(statement_text(n)).into_owned())
        .collect();
    (names, rows)
}

/// The transport claims both `ws` and `wss`, one row each.
#[test]
fn ws_claims_ws_and_wss() {
    let (names, rows) = published_claims();
    assert_eq!(names, ["ws", "wss"]);
    assert_eq!(rows.len(), names.len(), "one row per claim");
}

/// Every claim row states the transport's declaration (`meta.rs`, `claims.rs`): the ingress
/// selector forms, no egress forms, the facts it writes, a session that caches its principal, unit
/// 0 at the upgrade, and no status leg.
#[test]
fn every_claim_row_states_the_declaration() {
    use busbar_contract::abi::transport::UNIT0_UPGRADE;
    use busbar_contract::grammar::SelectorForm;
    use busbar_contract::transport::registry::facts as tfacts;
    const FORMS: &[SelectorForm] = &[
        SelectorForm::ExactPath,
        SelectorForm::PrefixOneLevel,
        SelectorForm::PathPattern,
        SelectorForm::PathSuffix,
        SelectorForm::PathContains,
        SelectorForm::HeaderExact,
        SelectorForm::HeaderPresent,
        SelectorForm::HeaderPrefix,
        SelectorForm::Sni,
        SelectorForm::Alpn,
        SelectorForm::Port,
    ];
    const N: usize = FORMS.len();
    let forms: [u8; N] = busbar_contract::abi::sdk::transport::form_codes(FORMS);
    let facts: Vec<&[u8]> = [tfacts::PATH, tfacts::PEER]
        .iter()
        .map(|f| f.as_bytes())
        .collect();
    let (_, rows) = published_claims();
    assert!(!rows.is_empty());
    for row in rows {
        assert_eq!(statement_text(&row.selector_forms), forms, "selector forms");
        assert!(
            statement_text(&row.egress_selector_forms).is_empty(),
            "no egress forms"
        );
        let stated: Vec<&[u8]> = if row.facts_len == 0 {
            Vec::new()
        } else {
            // SAFETY: `facts_len` `'static` strings at `facts`.
            unsafe { std::slice::from_raw_parts(row.facts, row.facts_len) }
                .iter()
                .map(statement_text)
                .collect()
        };
        assert_eq!(stated, facts, "transport facts");
        assert_eq!(
            row.session,
            u8::from(busbar_transport_ws::linked::SESSION),
            "session"
        );
        assert_eq!(row.session_bound, 1, "the session caches its principal");
        assert_eq!(
            row.unit0_trigger, UNIT0_UPGRADE,
            "unit 0 opens at the upgrade"
        );
        assert_eq!(row.status_at, 0, "no status leg");
        assert!(
            statement_text(&row.status_namespace).is_empty(),
            "no status numbering"
        );
    }
}

/// A refused upgrade's `Retry-After` reaches the host through the ABI.
#[test]
fn a_refused_upgrade_s_retry_after_reaches_the_host() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    dial.wire.clear();
    host.hear(
        &mut dial,
        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(dial.heads.len(), 1, "one head");
    assert_eq!(dial.heads[0].code, Some(429));
    assert_eq!(dial.heads[0].retry_after, Some(7), "the wait crosses");
    host.close();
}

/// Begin refuses a target that is not text.
#[test]
fn begin_refuses_a_target_that_is_not_text() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    let target: &'static [u8] = b"ws://svc.test/\xff\xfe";
    let (r, o) = host.begin_answer(SIDE_DIAL, Some(target), &[]);
    assert_eq!(r, Outcome::Failed, "a target that is not text is refused");
    let why = o.error.as_deref().unwrap_or_default();
    assert_eq!(why, b"begin: the target is not text");
    host.close();
}

/// A REFUSED UPGRADE'S WAIT, IN ITS HTTP-DATE FORM, CROSSES THE ABI (RFC 9110 §10.2.3): a `503`
/// whose `Retry-After` is an IMF-fixdate 120 s after the sink's unix clock (1790000000 s, so
/// 1790000120 s is Mon, 21 Sep 2026 14:15:20 GMT) is heard as 120 seconds, read against the wall
/// clock and not the monotonic one.
#[test]
fn a_refused_upgrade_s_retry_after_http_date_reaches_the_host() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    dial.wire.clear();
    host.hear(
        &mut dial,
        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Mon, 21 Sep 2026 14:15:20 GMT\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(dial.heads.len(), 1, "one head");
    assert_eq!(dial.heads[0].code, Some(503));
    assert_eq!(
        dial.heads[0].retry_after,
        Some(120),
        "the date's wait crosses"
    );
    host.close();
}

/// `begin` dialling `target`; the refusal's text.
fn refused_begin(host: &mut Host, target: &'static str) -> String {
    let (r, o) = host.begin_answer(SIDE_DIAL, Some(target.as_bytes()), &[]);
    assert_eq!(r, Outcome::Failed, "the open is refused");
    String::from_utf8(o.error.unwrap_or_default()).expect("the reason is text")
}

/// A refused open says its own cause: a target carrying userinfo is refused in those words.
#[test]
fn a_refused_open_says_why() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    assert_eq!(
        refused_begin(&mut host, "ws://u:p@host/"),
        "begin: the target carries userinfo; credentials never ride a URL"
    );
    host.close();
}

/// An accepted framing whose far end broke the protocol (a reserved opcode), on a host whose frame
/// buffer holds `frame_cap` bytes: the accepted end, after it has heard the violation.
fn broken_accept(frame_cap: usize) -> (Host, End) {
    let mut host = Host::open(linked(), (64 * 1024, frame_cap, 8));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    host.hear(&mut accept, &client_message(0x3, b""));
    (host, accept)
}

/// THE FAILED END PIECE CARRIES THE REASON: the bytes of the piece that ends a stream the far end
/// broke state how it broke it.
#[test]
fn a_failed_stream_s_end_piece_says_why() {
    let (host, accept) = broken_accept(64 * 1024);
    assert_eq!(
        accept.failures,
        [b"the far end broke the WebSocket protocol".to_vec()]
    );
    assert!(accept.ended && !accept.stream_end);
    host.close();
}

/// A FAILED PIECE IS NEVER SPLIT: a frame buffer smaller than its reason hands it as ONE piece,
/// flagged failed, its reason cut to the room; never as unflagged payload.
#[test]
fn a_failed_piece_is_never_handed_as_payload() {
    let (host, accept) = broken_accept(5);
    assert!(accept.frames.is_empty(), "no unflagged payload");
    assert_eq!(accept.failures, [b"the f".to_vec()]);
    assert!(accept.ended);
    host.close();
}

/// AN OVER-CEILING EMIT FAILS THE OP, NOT THE CONNECTION, WHATEVER IS QUEUED: with pieces still
/// owed to the host, the refused message is answered `Failed` with its text, the connection is not
/// ended, a later message goes out, and the backlog is still handed over.
#[test]
fn a_refused_emit_with_a_backlog_fails_the_op_and_keeps_the_connection() {
    let mut host = Host::open(linked(), (64 * 1024, 3, 1));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    let heard = [
        client_message(0x1, b"hello world"),
        client_message(0x1, b"second"),
    ]
    .concat();
    let (r, o) = host.ingest(accept.framing, &heard);
    assert!(host.take(r, &o, &mut accept), "pieces are still owed");
    let big = vec![b'x'; 32 * 1024 * 1024 + 1];
    let (r, o) = host.emit(&accept, &big, 0);
    assert_eq!(r, Outcome::Failed, "the refused message fails the op");
    assert!(o.error.as_ref().map_or(0, Vec::len) > 0, "and says why");
    host.say(&mut accept, "ok");
    host.carry(&mut accept, &mut dial);
    assert_eq!(texts(&dial), ["ok"], "a later message goes out");
    assert_eq!(
        texts(&accept),
        ["hello world", "second"],
        "the backlog is handed over"
    );
    assert!(!accept.ended && !accept.stream_end);
    host.close();
}

/// An upgrade request, its `Sec-WebSocket-Version` and `Sec-WebSocket-Key` lines as given.
fn upgrade_request(version: &str, key: &str) -> Vec<u8> {
    format!(
        "GET /chat HTTP/1.1\r\nHost: svc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{key}{version}\r\n"
    )
    .into_bytes()
}

const KEY: &str = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
const REFUSED_WHY: &[u8] =
    b"the upgrade request is not a WebSocket opening handshake this end can accept";

/// What the accepted end said after being refused: answered on the wire, the stream ended FAILED
/// (never whole), the connection ended.
fn assert_answered(end: &End, status_line: &str) {
    let wire = String::from_utf8_lossy(&end.wire);
    assert!(wire.starts_with(status_line), "the wire answers: {wire:?}");
    if status_line.contains("426") {
        assert!(wire.contains("Sec-WebSocket-Version: 13\r\n"), "{wire:?}");
        assert!(wire.contains("Upgrade: websocket\r\n"), "{wire:?}");
        assert!(wire.contains("Connection: Upgrade, close\r\n"), "{wire:?}");
    } else {
        assert!(wire.contains("Connection: close\r\n"), "{wire:?}");
    }
    assert_eq!(
        end.failures,
        [REFUSED_WHY.to_vec()],
        "the stream ended failed"
    );
    assert!(!end.stream_end, "never whole");
    assert!(end.ended, "the connection ended");
}

/// A REQUEST FOR A VERSION THIS END DOES NOT SPEAK IS ANSWERED 426 with the version it does (RFC
/// 6455 4.4), and one missing its key 400 (4.2.1); either way the stream ends failed.
#[test]
fn a_refused_upgrade_request_is_answered() {
    for (request, status) in [
        (
            upgrade_request("Sec-WebSocket-Version: 8\r\n", KEY),
            "HTTP/1.1 426",
        ),
        (
            upgrade_request("Sec-WebSocket-Version: 13\r\n", ""),
            "HTTP/1.1 400",
        ),
    ] {
        let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 8));
        let mut accept = host.begin(SIDE_ACCEPT, "");
        host.hear(&mut accept, &request);
        assert_answered(&accept, status);
        host.close();
    }
}

/// THE SAME REFUSAL THROUGH ADOPT: the request is the connection's leftover; `adopt` answers READY
/// with the 400/426 on the wire and a failed end piece.
#[test]
fn an_adopted_connection_whose_leftover_is_refused_is_answered() {
    for (request, status) in [
        (
            upgrade_request("Sec-WebSocket-Version: 8\r\n", KEY),
            "HTTP/1.1 426",
        ),
        (
            upgrade_request("Sec-WebSocket-Version: 13\r\n", ""),
            "HTTP/1.1 400",
        ),
    ] {
        let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 8));
        let mut accept = End::default();
        let (r, o) = host.adopt(SIDE_ACCEPT, &request);
        accept.framing = o.framing;
        let more = host.take(r, &o, &mut accept);
        host.again(more, &mut accept);
        assert_answered(&accept, status);
        host.close();
    }
}

/// AN OP ON A FRAMING THAT WAS ALREADY GONE FAILS THE OP: after a successful `refuse` the state is
/// gone; a later `ingest` answers `Failed` with an explained text, and ends nothing a second time.
#[test]
fn an_op_after_a_refuse_fails_and_does_not_end_the_stream_again() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 8));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    let (r, o) = host.refuse(accept.framing, &[]);
    assert_eq!(r, Outcome::Ready);
    let more = host.take(r, &o, &mut accept);
    host.again(more, &mut accept);
    let bytes = client_message(0x1, b"late");
    let (r, o) = host.ingest(accept.framing, &bytes);
    assert_eq!(r, Outcome::Failed, "the op fails");
    let why = o.error.as_deref().unwrap_or_default();
    assert_eq!(why, b"ingest: the connection is closed");
    assert_eq!(
        o.yielded.pieces_len, 0,
        "the failed op yields no second terminal piece"
    );
    assert_eq!(o.yielded.frame_len, 0);
    assert_eq!(o.yielded.wire_len, 0);
    assert_eq!(o.yielded.flags & (YIELD_ENDED | YIELD_MORE), 0);
    host.close();
}

/// A RE-CALLED `refuse` DRAINS: the contract re-calls the same op after READY with `YIELD_MORE`.
#[test]
fn a_re_called_refuse_hands_over_the_whole_refusal_and_the_close() {
    let mut host = Host::open(linked(), (16, 64 * 1024, 8));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    accept.wire.clear();
    let body = [b'r'; 100];
    let mut more = true;
    let mut calls = 0;
    while more {
        calls += 1;
        assert!(calls < 1000, "a re-call never ran dry");
        let (r, o) = host.refuse(accept.framing, &body);
        assert_eq!(r, Outcome::Ready, "call {calls}");
        more = host.take(r, &o, &mut accept);
    }
    assert!(calls > 1, "the refusal needed re-calls");
    let mut expect = vec![0x82, 100];
    expect.extend_from_slice(&body);
    expect.extend_from_slice(&[0x88, 2, 0x03, 0xE8]);
    assert_eq!(accept.wire, expect, "the refusal and the close, whole");
    host.close();
}

/// NEW INPUT ON A FRAMING A REFUSAL ALREADY CLOSED IS NOT SWALLOWED BY THE DRAIN: an emit with
/// bytes, while the refusal is still owed, answers `Failed` with the closed text, and the refusal
/// and its close still drain in full through the `refuse` re-calls.
#[test]
fn an_emit_after_a_refuse_with_a_backlog_fails_and_the_backlog_still_drains() {
    let mut host = Host::open(linked(), (16, 64 * 1024, 8));
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    accept.wire.clear();
    let body = [b'r'; 100];
    let refuse = |host: &mut Host, accept: &mut End| {
        let (r, o) = host.refuse(accept.framing, &body);
        assert_eq!(r, Outcome::Ready);
        host.take(r, &o, accept)
    };
    let mut more = refuse(&mut host, &mut accept);
    assert!(more, "the refusal is still owed");
    let (r, o) = host.emit(&accept, b"new data", 0);
    assert_eq!(r, Outcome::Failed, "new data on a closed framing fails");
    let why = o.error.as_deref().unwrap_or_default();
    assert_eq!(why, b"emit: the connection is closed");
    let mut calls = 0;
    while more {
        calls += 1;
        assert!(calls < 1000, "a re-call never ran dry");
        more = refuse(&mut host, &mut accept);
    }
    let mut expect = vec![0x82, 100];
    expect.extend_from_slice(&body);
    expect.extend_from_slice(&[0x88, 2, 0x03, 0xE8]);
    assert_eq!(accept.wire, expect, "the backlog drains in full");
    host.close();
}

/// The text an answer's head names.
fn said(error: Option<&[u8]>) -> String {
    let Some(error) = error else {
        return String::new();
    };
    String::from_utf8(error.to_vec()).expect("the reason is text")
}

/// A CARRIER OP IS REFUSED BY NAME: the ws framer serves none of them, and says which op it was
/// asked for.
#[test]
fn a_carrier_op_is_refused_by_name() {
    use busbar_contract::abi::mechanism::call::OutHead;
    use busbar_contract::abi::transport::{
        AcceptIn, AcceptOut, ArrivalIn, ArrivalOut, ConnIn, ConnOut, DialIn, FramingIn, IoOut,
        ListenIn, ListenOut, ReadIn, ShutIn, WriteIn,
    };
    let mut host = Host::open(linked(), (1024, 1024, 4));
    macro_rules! refused {
        ($field:ident, $slot:ident, $in:ty, $out:ty, $text:literal) => {{
            let called: Called<'_, $in, $out> = host.t.call::<{ slot::$slot }>(Loans::<$in>::new());
            let answered = match called {
                Called::Ready(a) => (a.outcome(), said(a.error())),
                Called::Pending(p) => {
                    p.leak_loans();
                    panic!(concat!(stringify!($field), " answered SHORT"));
                }
            };
            assert_eq!(answered, (Outcome::Refused, $text.to_owned()));
        }};
    }
    refused!(
        listen,
        LISTEN,
        ListenIn,
        ListenOut,
        "listen: the ws framer does not serve this op"
    );
    refused!(
        accept,
        ACCEPT,
        AcceptIn,
        AcceptOut,
        "accept: the ws framer does not serve this op"
    );
    refused!(
        dial,
        DIAL,
        DialIn,
        ConnOut,
        "dial: the ws framer does not serve this op"
    );
    refused!(
        read,
        READ,
        ReadIn,
        IoOut,
        "read: the ws framer does not serve this op"
    );
    refused!(
        write,
        WRITE,
        WriteIn,
        IoOut,
        "write: the ws framer does not serve this op"
    );
    refused!(
        flush,
        FLUSH,
        ConnIn,
        OutHead,
        "flush: the ws framer does not serve this op"
    );
    refused!(
        shut,
        SHUT,
        ShutIn,
        OutHead,
        "shut: the ws framer does not serve this op"
    );
    refused!(
        arrival,
        ARRIVAL,
        ArrivalIn,
        ArrivalOut,
        "arrival: the ws framer does not serve this op"
    );
    refused!(
        detach,
        DETACH,
        FramingIn,
        FramerOut,
        "detach: the ws framer does not serve this op"
    );
    host.close();
}

/// An operation on an unknown framing names the failed operation.
#[test]
fn an_unknown_framing_fails_by_op() {
    let mut host = Host::open(linked(), (1024, 1024, 4));
    let (r, o) = host.ingest(77, &[]);
    assert_eq!(
        (r, said(o.error.as_deref())),
        (Outcome::Failed, "ingest: no such framing".to_owned())
    );
    host.close();
}

/// `begin` dialling `target` with `fields` (name, value); the refusal's text, or `None` once it
/// opens.
fn begin_with_fields(
    host: &mut Host,
    target: &'static str,
    fields: &[(&[u8], &[u8])],
) -> Option<String> {
    let (r, o) = host.begin_answer(SIDE_DIAL, Some(target.as_bytes()), fields);
    (r == Outcome::Failed).then(|| said(o.error.as_deref()))
}

/// A dial requesting an extension is refused with an explanation.
#[test]
fn a_dial_asking_for_an_extension_is_refused_in_words() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    assert_eq!(
        begin_with_fields(
            &mut host,
            "ws://svc.test/x",
            &[(b"Sec-WebSocket-Extensions", b"permessage-deflate")]
        )
        .as_deref(),
        Some("begin: the opening field sec-websocket-extensions asks for an extension, and this end supports none")
    );
    host.close();
}

/// The tail declares the operations the door serves.
#[test]
fn the_tail_states_the_ops_the_door_serves() {
    use busbar_contract::abi::transport::{FACT_ACCEPTS, FACT_ADOPTS, FACT_DIALS};
    let tail = stated_tail();
    assert_eq!(tail.facts, FACT_ACCEPTS | FACT_DIALS | FACT_ADOPTS);
}

/// An opening field the upgrade cannot carry is refused with an explanation.
#[test]
fn an_opening_field_the_upgrade_cannot_carry_is_refused_as_such() {
    const WHY: &str = "begin: an opening field is not a valid HTTP field, and the upgrade request cannot carry it";
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    for field in [
        (&b"authorization"[..], &b"Bearer sk\r\nX-Evil: 1"[..]),
        (&b"bad name"[..], &b"v"[..]),
    ] {
        let said = begin_with_fields(&mut host, "ws://svc.test/x", &[field]);
        assert_eq!(said.as_deref(), Some(WHY), "{field:?}");
    }
    host.close();
}

/// A dialing end refuses to adopt a stream.
#[test]
fn a_dialling_end_adopts_nothing() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 8));
    let leftover = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
    let (r, o) = host.adopt(SIDE_DIAL, leftover);
    assert_eq!(r, Outcome::Failed);
    assert_eq!(
        said(o.error.as_deref()),
        "adopt: the stream handed over is not one this end can adopt"
    );
    host.close();
}

/// Opening-field checks apply to dials, and a bad target is reported before field errors.
#[test]
fn the_field_checks_are_a_dials_and_a_bad_target_says_so_first() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    for field in [
        (&b"sec-websocket-extensions"[..], &b"permessage-deflate"[..]),
        (&b"bad name"[..], &b"v"[..]),
    ] {
        assert_eq!(
            begin_with_fields(&mut host, "http://svc.test/x", &[field]).as_deref(),
            Some("begin: the target is not a ws:// or wss:// URL"),
            "{field:?}"
        );
    }
    let (n, v) = (b"bad name", b"v");
    let (r, o) = host.begin_answer(SIDE_ACCEPT, None, &[(&n[..], &v[..])]);
    assert_eq!(r, Outcome::Ready, "{}", said(o.error.as_deref()));
    host.close();
}
