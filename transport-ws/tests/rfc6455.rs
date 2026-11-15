// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `ws` DOOR AGAINST RFC 6455, AS AUTOBAHN|TESTSUITE GRADES IT: the accepted end of the door,
//! driven over the transport kind's table exactly as the connector drives it, with a far end that
//! writes raw client frames (masked, chopped, broken on purpose) and reads the raw frames the door
//! answers. The door is opened through the plugin test facade's host (core's real admission and
//! dispatcher, SDK-SAFE-TEST-HOST 3.1-3.4), every op a dispatcher crossing, with no `unsafe`; the
//! one lifecycle case (`validate`) is in `door_raw.rs`.

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::check::check_framer;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, FramerYield, IngestIn,
    CLOSE_CAPACITY_EXHAUSTED, CLOSE_DRAIN, CLOSE_NORMAL, CLOSE_PEER_CLOSED, CLOSE_POISONED,
    CLOSE_REVOKED, CLOSE_TIMEOUT, CLOSE_TRANSPORT_FAILED, EMIT_TEXT, PIECE_END, PIECE_END_OF_FRAME,
    PIECE_STREAM_FAILED, PIECE_TEXT, SIDE_ACCEPT, YIELD_ENDED, YIELD_MORE,
};
use busbar_plugin_test::{zeroed, Buf, Called, Image, Loans, Opened, Transport};

/// A message's kind as this harness names it: what its pieces state (`PIECE_TEXT` or nothing) and
/// what an `emit` asks for (`EMIT_TEXT` or nothing).
const UTF8: u8 = 1;
const OCTETS: u8 = 2;

/// What one op answered: the bytes for the far side, the frames for the layer above (each with
/// the kind its first piece stated), whether the stream ended (its `PIECE_END` piece),
/// and whether the connection's frames did.
#[derive(Debug, Default)]
struct Said {
    wire: Vec<u8>,
    frames: Vec<(Vec<u8>, u8)>,
    stream_end: bool,
    /// The stream ended FAILED (`PIECE_STREAM_FAILED` on its end piece), not cleanly.
    failed: bool,
    ended: bool,
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// One framer op's answer, copied out of the crossing: its outcome, its `out`'s yield and framing,
/// and what its sink's buffers hold up to the lengths the yield states.
struct Answered {
    outcome: Outcome,
    yielded: FramerYield,
    framing: u64,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
}

impl Answered {
    /// The `out` the kind's check reads: its yield and framing (its head is the host's).
    fn out(&self) -> FramerOut {
        let mut out: FramerOut = zeroed();
        out.yielded = self.yielded;
        out.framing = self.framing;
        out
    }
}

/// The host: the linked door, opened on the facade's host, and the message it is assembling.
struct Host {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _core: busbar_plugin_test::Host,
    open: Option<(Vec<u8>, u8)>,
}

const CAP: usize = 64 * 1024;
/// The pieces the host's sink holds.
const PIECES: usize = 64;

impl Host {
    fn new() -> Self {
        Self::with_settings(b"")
    }

    /// An instance opened with `settings` (JSON; empty = the host handed none).
    fn with_settings(settings: &[u8]) -> Self {
        let core = busbar_plugin_test::Host::new(busbar_contract::services::test_caller_binding());
        let t = core
            .open(
                Image::<Transport>::linked(busbar_transport_ws::door),
                "ws-rfc6455",
                settings,
            )
            .unwrap_or_else(|e| panic!("the door opens: {e:?}"));
        Self {
            t,
            _core: core,
            open: None,
        }
    }

    /// Lends the host's sink to one crossing.
    fn lend(s: &mut Loans<FramerSink>) -> Keys {
        let keys = Keys {
            wire: s.wire(CAP),
            frame: s.frame(CAP),
            pieces: s.pieces(PIECES),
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
            yielded: y,
            framing: a.get(|o| o.framing),
            wire: wire[..(y.wire_len as usize).min(wire.len())].to_vec(),
            frame: frame[..(y.frame_len as usize).min(frame.len())].to_vec(),
            pieces: pieces[..(y.pieces_len as usize).min(pieces.len())].to_vec(),
        }
    }

    /// Take one answer into `said`; `true` = call again.
    fn take(&mut self, o: &Answered, said: &mut Said) -> bool {
        check_framer(
            Outcome::Ready,
            &o.out(),
            &o.pieces,
            CAP as u64,
            CAP as u64,
            PIECES as u64,
        )
        .expect("the answer passes the kind's check");
        said.wire.extend_from_slice(&o.wire);
        for p in &o.pieces {
            let b = &o.frame[p.offset as usize..(p.offset + p.len) as usize];
            let kind = if p.flags & PIECE_TEXT != 0 {
                UTF8
            } else {
                OCTETS
            };
            let open = self.open.get_or_insert_with(|| (Vec::new(), kind));
            open.0.extend_from_slice(b);
            if p.flags & PIECE_END_OF_FRAME != 0 {
                let (bytes, kind) = self.open.take().expect("a frame");

                if p.flags & (PIECE_END | PIECE_STREAM_FAILED) != 0 {
                    assert_eq!(
                        bytes.is_empty(),
                        p.flags & PIECE_STREAM_FAILED == 0,
                        "a stream's end carries no message, a failed one says why"
                    );
                    said.stream_end = true;
                    said.failed |= p.flags & PIECE_STREAM_FAILED != 0;
                } else {
                    said.frames.push((bytes, kind));
                }
            }
        }
        said.ended |= o.yielded.flags & YIELD_ENDED != 0;
        o.yielded.flags & YIELD_MORE != 0
    }

    fn accept(&mut self) -> u64 {
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(SIDE_ACCEPT)
            .scheme(busbar_contract::abi::host::service::SCHEME_PLAIN)
            .target(b"")
            .sink(|s| keys = Some(Self::lend(s)));
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::BEGIN }>(i), &keys);
        let r = o.outcome;
        assert_eq!(r, Outcome::Ready);
        let framing = o.framing;
        let said = self.ingest(framing, UPGRADE);
        assert!(
            String::from_utf8_lossy(&said.wire).starts_with("HTTP/1.1 101"),
            "the upgrade is answered"
        );
        framing
    }

    /// One `ingest` on `framing`, `bytes` lent (`None`: the re-call, none lent): the answer.
    fn ingest_call(&mut self, framing: u64, bytes: Option<&[u8]>) -> Answered {
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(framing).sink(|s| keys = Some(Self::lend(s)));
        if let Some(bytes) = bytes {
            i.bytes(bytes);
        }
        let keys = keys.expect("the sink was built");
        Self::answered(self.t.call::<{ slot::INGEST }>(i), &keys)
    }

    /// `ingest` `bytes`, then the re-calls; answers the outcome of the first call too.
    fn ingest_answer(&mut self, framing: u64, bytes: &[u8]) -> (Outcome, Said) {
        let mut said = Said::default();
        let o = self.ingest_call(framing, Some(bytes));
        let r = o.outcome;
        if r != Outcome::Ready {
            return (r, said);
        }
        let mut more = self.take(&o, &mut said);
        while more {
            let o = self.ingest_call(framing, None);
            let r = o.outcome;
            assert_eq!(r, Outcome::Ready);
            more = self.take(&o, &mut said);
        }
        (r, said)
    }

    fn ingest(&mut self, framing: u64, bytes: &[u8]) -> Said {
        let (r, said) = self.ingest_answer(framing, bytes);
        assert_eq!(r, Outcome::Ready, "ingest answers READY");
        said
    }

    /// One `emit` on `framing`: `first` = (the message's bytes, its `EmitIn::flags`), lent as one
    /// whole message; `None` = the re-call, nothing lent. The answer.
    fn emit_call(&mut self, framing: u64, first: Option<(&[u8], u32)>) -> Answered {
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(framing).sink(|s| keys = Some(Self::lend(s)));
        if let Some((bytes, flags)) = first {
            i.end_of_frame(1).flags(flags).bytes(bytes);
        }
        let keys = keys.expect("the sink was built");
        Self::answered(self.t.call::<{ slot::EMIT }>(i), &keys)
    }

    /// `emit` one whole message of `kind` (`UTF8` = `EMIT_TEXT`); answers the outcome and what it said.
    fn emit(&mut self, framing: u64, kind: u8, bytes: &[u8]) -> (Outcome, Said) {
        let mut said = Said::default();
        let flags = if kind == UTF8 { EMIT_TEXT } else { 0 };
        let o = self.emit_call(framing, Some((bytes, flags)));
        let r = o.outcome;
        if r != Outcome::Ready {
            return (r, said);
        }
        let mut more = self.take(&o, &mut said);
        while more {
            let o = self.emit_call(framing, None);
            assert_eq!(o.outcome, Outcome::Ready);
            more = self.take(&o, &mut said);
        }
        (r, said)
    }

    fn finish(&mut self, framing: u64, reason: u32) -> Said {
        let mut said = Said::default();
        let mut i = Loans::<FinishIn>::new();
        let mut keys = None;
        i.framing(framing)
            .reason(reason)
            .sink(|s| keys = Some(Self::lend(s)));
        let keys = keys.expect("the sink was built");
        let o = Self::answered(self.t.call::<{ slot::FINISH }>(i), &keys);
        let r = o.outcome;
        assert_eq!(r, Outcome::Ready);
        self.take(&o, &mut said);
        said
    }
}

const UPGRADE: &[u8] = b"GET /echo HTTP/1.1\r\nHost: svc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

const TEXT: u8 = 0x1;
const BINARY: u8 = 0x2;
const CONTINUATION: u8 = 0x0;
const CLOSE: u8 = 0x8;
const PING: u8 = 0x9;

/// One client frame: masked (with a key that is not zero, so unmasking is exercised), `rsv` the
/// three reserved bits.
fn client(fin: bool, rsv: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut f = vec![(u8::from(fin) << 7) | (rsv << 4) | opcode];
    match payload.len() {
        n if n < 126 => f.push(0x80 | n as u8),
        n if n <= 0xffff => {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(k, b)| b ^ mask[k % 4]));
    f
}

/// A client close frame carrying `code`.
fn close(code: u16) -> Vec<u8> {
    client(true, 0, CLOSE, &code.to_be_bytes())
}

/// The frames the door wrote (unmasked, as a server writes them): `(opcode, payload)`.
fn server_frames(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while wire.len() >= 2 {
        let opcode = wire[0] & 0x0f;
        let (len, at) = match wire[1] & 0x7f {
            126 => (usize::from(u16::from_be_bytes([wire[2], wire[3]])), 4),
            127 => {
                let mut l = [0_u8; 8];
                l.copy_from_slice(&wire[2..10]);
                (u64::from_be_bytes(l) as usize, 10)
            }
            l => (usize::from(l), 2),
        };
        assert_eq!(wire[1] & 0x80, 0, "a server frame is never masked");
        out.push((opcode, wire[at..at + len].to_vec()));
        wire = &wire[at + len..];
    }
    out
}

/// The code of the close frame among `frames`, if there is one.
fn close_code(frames: &[(u8, Vec<u8>)]) -> Option<u16> {
    frames
        .iter()
        .find(|(op, _)| *op == CLOSE)
        .map(|(_, p)| u16::from_be_bytes([p[0], p[1]]))
}

#[test]
fn a_text_message_is_handed_up_as_utf8_and_a_binary_one_as_octets() {
    let mut h = Host::new();
    let f = h.accept();
    let said = h.ingest(f, &client(true, 0, TEXT, "Hello, world!".as_bytes()));
    println!(
        "PROOF kind: a text message is handed up as {:?}",
        said.frames
    );
    assert_eq!(
        said.frames,
        [(b"Hello, world!".to_vec(), UTF8)],
        "a text message's pieces state PIECE_TEXT"
    );
    let said = h.ingest(f, &client(true, 0, BINARY, &[0xfe, 0xff, 0x00]));
    assert_eq!(said.frames, [(vec![0xfe, 0xff, 0x00], OCTETS)]);

    let mut two = client(false, 0, TEXT, "frag".as_bytes());
    two.extend(client(true, 0, CONTINUATION, "ment".as_bytes()));
    let said = h.ingest(f, &two);
    assert_eq!(said.frames, [(b"fragment".to_vec(), UTF8)]);
}

/// An empty message retains its kind and does not end the stream.
#[test]
fn an_empty_message_keeps_its_kind_and_never_ends_the_stream() {
    let mut h = Host::new();
    let f = h.accept();
    let said = h.ingest(f, &client(true, 0, TEXT, b""));
    println!(
        "PROOF empty: an empty text message is handed up as {:?} stream_end={}",
        said.frames, said.stream_end
    );
    assert_eq!(said.frames, [(Vec::new(), UTF8)]);
    assert!(!said.stream_end, "an empty message is not the stream's end");
    let said = h.ingest(f, &client(true, 0, BINARY, b""));
    assert_eq!(said.frames, [(Vec::new(), OCTETS)]);
    assert!(!said.stream_end);
    let mut three = client(false, 0, TEXT, b"");
    three.extend(client(false, 0, CONTINUATION, b""));
    three.extend(client(true, 0, CONTINUATION, b""));
    let said = h.ingest(f, &three);
    assert_eq!(said.frames, [(Vec::new(), UTF8)]);
    assert!(!said.stream_end);
    let said = h.ingest(f, &client(true, 0, TEXT, b"after"));
    assert_eq!(
        said.frames,
        [(b"after".to_vec(), UTF8)],
        "the stream serves on"
    );
}

#[test]
fn an_emit_sends_the_kind_it_states_and_binary_when_it_states_none() {
    let mut h = Host::new();
    let f = h.accept();
    let (r, said) = h.emit(f, UTF8, "Hello, world!".as_bytes());
    assert_eq!(r, Outcome::Ready);
    let frames = server_frames(&said.wire);
    println!(
        "PROOF kind: an EMIT_TEXT emit goes out as opcode {:?}",
        frames
    );
    assert_eq!(
        frames,
        [(TEXT, b"Hello, world!".to_vec())],
        "a text message"
    );
    let (_, said) = h.emit(f, OCTETS, &[1, 2, 3]);
    assert_eq!(server_frames(&said.wire), [(BINARY, vec![1, 2, 3])]);

    let (_, said) = h.emit(f, UTF8, b"");
    assert_eq!(server_frames(&said.wire), [(TEXT, Vec::new())]);

    let (r, said) = h.emit(f, UTF8, &[0xce, 0xba, 0xe1, 0xbd]);
    assert_eq!(r, Outcome::Failed, "an EMIT_TEXT emit that is not UTF-8");
    assert!(said.wire.is_empty());

    let (r, said) = h.emit(f, UTF8, "κόσμε".as_bytes());
    assert_eq!(r, Outcome::Ready);
    assert_eq!(
        server_frames(&said.wire),
        [(TEXT, "κόσμε".as_bytes().to_vec())]
    );
}

#[test]
fn a_peer_close_is_answered_with_the_peer_code_after_a_message_exchange() {
    for code in [1000_u16, 1001, 3000, 4999] {
        let mut h = Host::new();
        let f = h.accept();

        let said = h.ingest(f, &client(true, 0, BINARY, b"Hello"));
        let (bytes, _) = said.frames[0].clone();
        let (_, echo) = h.emit(f, OCTETS, &bytes);
        assert_eq!(server_frames(&echo.wire), [(BINARY, b"Hello".to_vec())]);
        let said = h.ingest(f, &close(code));
        let answered = close_code(&server_frames(&said.wire));
        println!("PROOF close: the peer closed with {code}, the door answered {answered:?}");
        assert_eq!(answered, Some(code), "the peer's own code comes back");
        assert!(said.stream_end && said.ended, "and the frames end");
        assert!(!said.failed, "a peer's close ends the stream cleanly");
        let after = h.finish(f, CLOSE_NORMAL);
        assert_eq!(
            close_code(&server_frames(&after.wire)),
            None,
            "the close was answered once"
        );
    }
}

#[test]
fn closing_because_the_peer_left_is_an_orderly_close_never_going_away() {
    let mut h = Host::new();
    let f = h.accept();
    let said = h.finish(f, CLOSE_PEER_CLOSED);
    let code = close_code(&server_frames(&said.wire));
    println!("PROOF close: a close for a peer that left carries {code:?}");
    assert_eq!(
        code,
        Some(1000),
        "1001 is this end going away, not the peer"
    );
}

/// A drain closes with 1012 (Service Restart), matching predev; v1.5.5 had no WebSocket transport.
#[test]
fn a_drain_closes_with_1012() {
    let mut h = Host::new();
    let f = h.accept();
    let said = h.finish(f, CLOSE_DRAIN);
    assert_eq!(close_code(&server_frames(&said.wire)), Some(1012));
}

/// Every reason this end closes for puts its own RFC 6455 code on the wire, a distinct one per
/// reason a peer can act on, and never a reserved code (1005, 1006, 1015); the in-process
/// transport's battery pinned the same table, which now has one home, the framer.
#[test]
fn each_close_reason_puts_its_own_code_on_the_wire() {
    for (reason, code) in [
        (CLOSE_NORMAL, 1000_u16),
        (CLOSE_PEER_CLOSED, 1000),
        (CLOSE_DRAIN, 1012),
        (CLOSE_POISONED, 1011),
        (CLOSE_REVOKED, 1008),
        (CLOSE_TIMEOUT, 1013),
        (CLOSE_TRANSPORT_FAILED, 1011),
        (CLOSE_CAPACITY_EXHAUSTED, 1013),
    ] {
        let mut h = Host::new();
        let f = h.accept();
        let said = h.finish(f, reason);
        assert_eq!(
            close_code(&server_frames(&said.wire)),
            Some(code),
            "close reason {reason}"
        );
    }
}

/// The far side sends `bytes` (a valid message, then a violation) in ONE chop: the message is
/// handed up, the frames end, the layer above still answers it, and the close carries `code`.
fn answered_then_failed(case: &str, bytes: &[u8], code: u16) {
    let mut h = Host::new();
    let f = h.accept();
    let (r, said) = h.ingest_answer(f, bytes);
    assert_eq!(
        r,
        Outcome::Ready,
        "{case}: the message before the violation is answered"
    );
    let handed: Vec<&[u8]> = said.frames.iter().map(|(b, _)| b.as_slice()).collect();
    assert_eq!(
        handed,
        [b"Hello, world!"],
        "{case}: the message before the violation is handed up"
    );
    assert!(
        said.stream_end && said.ended,
        "{case}: the frames end at the violation"
    );
    assert!(
        said.failed,
        "{case}: and the stream ends FAILED, not cleanly"
    );
    let (r, echo) = h.emit(f, OCTETS, b"Hello, world!");
    assert_eq!(
        r,
        Outcome::Ready,
        "{case}: the layer above still answers it"
    );
    let closed = h.finish(f, CLOSE_NORMAL);
    let mut wire = echo.wire;
    wire.extend(closed.wire);
    let frames = server_frames(&wire);
    println!("PROOF strict {case}: the door wrote {frames:?}");
    assert_eq!(
        frames,
        [
            (BINARY, b"Hello, world!".to_vec()),
            (CLOSE, code.to_be_bytes().to_vec())
        ],
        "{case}: the echo, then the close with the failure's code"
    );
}

#[test]
fn a_violation_after_a_message_is_answered_after_the_message() {
    let hello = || client(true, 0, BINARY, b"Hello, world!");

    let mut b = hello();
    b.extend(client(true, 2, BINARY, b"Hello, world!"));
    b.extend(client(true, 0, PING, b""));
    answered_then_failed("3.2 reserved bit", &b, 1002);

    let mut b = hello();
    b.extend(client(true, 0, 5, b""));
    b.extend(client(true, 0, PING, b""));
    answered_then_failed("4.1.3 reserved opcode", &b, 1002);

    let mut b = hello();
    b.extend(client(true, 0, 13, b""));
    b.extend(client(true, 0, PING, b""));
    answered_then_failed("4.2.3 reserved control opcode", &b, 1002);

    let mut b = client(false, 0, BINARY, b"Hello, ");
    b.extend(client(true, 0, CONTINUATION, b"world!"));
    b.extend(client(false, 0, CONTINUATION, b"fragment3"));
    b.extend(client(true, 0, BINARY, b"fragment4"));
    answered_then_failed("5.15 continuation with nothing to continue", &b, 1002);
}

#[test]
fn a_violation_alone_ends_the_frames_and_closes_with_1002() {
    let mut h = Host::new();
    let f = h.accept();

    let (r, said) = h.ingest_answer(f, &client(true, 1 << 2, TEXT, b"Hello, world!"));
    assert_eq!(
        r,
        Outcome::Ready,
        "the violation ends the frames, it is no fault"
    );
    assert!(said.frames.is_empty() && said.stream_end && said.ended);
    assert!(said.failed, "a violation ends the stream FAILED");
    let closed = h.finish(f, CLOSE_NORMAL);
    assert_eq!(close_code(&server_frames(&closed.wire)), Some(1002));
}

/// Autobahn 6.4.3/6.4.4: one text frame sent in chops, an inner chop making it invalid (F4 90 80 80
/// is past U+10FFFF).
#[test]
fn invalid_utf8_inside_one_frame_fails_the_connection_at_the_bad_byte() {
    let part1 = "κόσμε".as_bytes();
    let part2: &[u8] = &[0xf4, 0x90, 0x80, 0x80];
    let part3: &[u8] = b"edited";
    let mut payload = part1.to_vec();
    payload.extend_from_slice(part2);
    payload.extend_from_slice(part3);
    let frame = client(true, 0, TEXT, &payload);
    let header = frame.len() - payload.len();
    let (a, rest) = frame.split_at(header + part1.len());
    let (b, c) = rest.split_at(part2.len());
    let (b1, b2) = b.split_at(2);

    for (case, chops, fails_at) in [
        ("6.4.3", vec![a, b, c], 1),
        ("6.4.4", vec![a, b1, b2, c], 1),
    ] {
        let mut h = Host::new();
        let f = h.accept();
        for (k, chop) in chops.iter().enumerate() {
            let heard = h.ingest(f, chop);
            assert!(
                heard.frames.is_empty(),
                "{case}: the bad text is never handed up"
            );
            assert_eq!(
                heard.stream_end && heard.ended && heard.failed,
                k == fails_at,
                "{case}: chop {k}: the connection fails at the bad byte, not before or after"
            );
        }
        let closed = h.finish(f, CLOSE_NORMAL);
        assert_eq!(
            close_code(&server_frames(&closed.wire)),
            Some(1007),
            "{case}: the close says the payload was not UTF-8"
        );
    }
}

#[test]
fn a_code_point_split_across_chops_and_fragments_is_valid() {
    let mut h = Host::new();
    let f = h.accept();
    let text = "Hello-µ@ßöäüàá-UTF-8!!";
    let frame = client(true, 0, TEXT, text.as_bytes());

    let mut frames = Vec::new();
    for b in &frame {
        let said = h.ingest(f, std::slice::from_ref(b));
        assert!(!said.ended, "a split code point is no failure");
        frames.extend(said.frames);
    }

    let bytes = text.as_bytes();
    for (k, b) in bytes.iter().enumerate() {
        let opcode = if k == 0 { TEXT } else { CONTINUATION };
        let said = h.ingest(
            f,
            &client(k + 1 == bytes.len(), 0, opcode, std::slice::from_ref(b)),
        );
        assert!(
            !said.ended,
            "a code point split across fragments is no failure"
        );
        frames.extend(said.frames);
    }
    let handed: Vec<&[u8]> = frames.iter().map(|(b, _)| b.as_slice()).collect();
    assert_eq!(handed, [bytes, bytes], "both arrive whole");
}

/// Autobahn's "small text message" (cases 3.x and 4.x).
const SMALL: &[u8] = b"Hello, world!";

/// The far side sends `chop` (a whole text message `first`, then a violation) in one read.
fn strict(case: &str, chop: &[u8], first: &[u8]) {
    let mut h = Host::new();
    let f = h.accept();
    let (r, said) = h.ingest_answer(f, chop);
    assert_eq!(r, Outcome::Ready, "{case}: the violation is no fault");
    assert_eq!(
        said.frames,
        [(first.to_vec(), UTF8)],
        "{case}: the text message before the violation is handed up, as text"
    );
    assert!(
        said.stream_end && said.ended && said.failed,
        "{case}: the frames end FAILED at the violation"
    );
    assert_eq!(
        close_code(&server_frames(&said.wire)),
        None,
        "{case}: no close before the message is answered"
    );
    let (r, echo) = h.emit(f, UTF8, first);
    assert_eq!(r, Outcome::Ready, "{case}: the echo is still written");
    let closed = h.finish(f, CLOSE_NORMAL);
    let mut wire = echo.wire;
    wire.extend(closed.wire);
    let frames = server_frames(&wire);
    println!("PROOF autobahn {case}: the door wrote {frames:?}");
    assert_eq!(
        frames,
        [
            (TEXT, first.to_vec()),
            (CLOSE, 1002_u16.to_be_bytes().to_vec())
        ],
        "{case}: the echo, then the close with 1002"
    );
}

/// The small text message, then `violation`, then a ping (the 3.x and 4.x shape), in one read.
fn after_small(violation: &[u8]) -> Vec<u8> {
    let mut b = client(true, 0, TEXT, SMALL);
    b.extend_from_slice(violation);
    b.extend(client(true, 0, PING, b""));
    b
}

#[test]
fn autobahn_3_2_reserved_bits_2_after_a_text_message() {
    strict("3.2", &after_small(&client(true, 2, TEXT, SMALL)), SMALL);
}

/// 3.3 writes frame by frame; on loopback the subject's one read took all three.
#[test]
fn autobahn_3_3_reserved_bits_3_after_a_text_message() {
    strict("3.3", &after_small(&client(true, 3, TEXT, SMALL)), SMALL);
}

#[test]
fn autobahn_4_1_3_reserved_non_control_opcode_5_after_a_text_message() {
    strict("4.1.3", &after_small(&client(true, 0, 5, b"")), SMALL);
}

#[test]
fn autobahn_4_1_4_reserved_non_control_opcode_6_with_payload_after_a_text_message() {
    strict("4.1.4", &after_small(&client(true, 0, 6, SMALL)), SMALL);
}

#[test]
fn autobahn_4_2_3_reserved_control_opcode_13_after_a_text_message() {
    strict("4.2.3", &after_small(&client(true, 0, 13, b"")), SMALL);
}

#[test]
fn autobahn_4_2_4_reserved_control_opcode_14_with_payload_after_a_text_message() {
    strict("4.2.4", &after_small(&client(true, 0, 14, SMALL)), SMALL);
}

/// Two fragments, a continuation with nothing to continue, then a whole text message, in one chop.
#[test]
fn autobahn_5_15_a_continuation_with_nothing_to_continue_after_a_fragmented_message() {
    let mut b = client(false, 0, TEXT, b"fragment1");
    b.extend(client(true, 0, CONTINUATION, b"fragment2"));
    b.extend(client(false, 0, CONTINUATION, b"fragment3"));
    b.extend(client(true, 0, TEXT, b"fragment4"));
    strict("5.15", &b, b"fragment1fragment2");
}

/// The far side sends `frames` (one empty message of `kind`, `rounds` times over, each after the
/// echo of the one before, as Autobahn waits for it): each is handed up as an empty message of its
/// kind, never as the stream's end, and its echo is an empty message of the same opcode.
fn empty_echoed(case: &str, frames: &[u8], kind: u8, rounds: usize) {
    let opcode = if kind == UTF8 { TEXT } else { BINARY };
    let mut h = Host::new();
    let f = h.accept();
    for round in 0..rounds {
        let said = h.ingest(f, frames);
        assert_eq!(
            said.frames,
            [(Vec::new(), kind)],
            "{case} #{round}: an empty message is handed up, its kind stated"
        );
        assert!(
            !said.stream_end && !said.ended,
            "{case} #{round}: an empty message is not the stream's end"
        );
        let (r, echo) = h.emit(f, kind, b"");
        assert_eq!(r, Outcome::Ready, "{case} #{round}: the echo is written");
        assert_eq!(
            server_frames(&echo.wire),
            [(opcode, Vec::new())],
            "{case} #{round}: the echo is an empty message of the same kind"
        );
    }
    println!("PROOF autobahn {case}: {rounds} empty message(s) echoed in kind");
    let closed = h.ingest(f, &close(1000));
    assert_eq!(
        close_code(&server_frames(&closed.wire)),
        Some(1000),
        "{case}: the closing handshake is answered"
    );
    assert!(closed.stream_end && !closed.failed);
}

#[test]
fn autobahn_1_1_1_an_empty_text_message() {
    empty_echoed("1.1.1", &client(true, 0, TEXT, b""), UTF8, 1);
}

#[test]
fn autobahn_1_2_1_an_empty_binary_message() {
    empty_echoed("1.2.1", &client(true, 0, BINARY, b""), OCTETS, 1);
}

#[test]
fn autobahn_6_1_1_a_text_message_of_length_0() {
    empty_echoed("6.1.1", &client(true, 0, TEXT, b""), UTF8, 1);
}

#[test]
fn autobahn_6_1_2_a_text_message_of_three_empty_fragments() {
    let mut three = client(false, 0, TEXT, b"");
    three.extend(client(false, 0, CONTINUATION, b""));
    three.extend(client(true, 0, CONTINUATION, b""));
    empty_echoed("6.1.2", &three, UTF8, 1);
}

#[test]
fn autobahn_9_7_1_a_thousand_empty_text_messages() {
    empty_echoed("9.7.1", &client(true, 0, TEXT, b""), UTF8, 1000);
}

#[test]
fn autobahn_9_8_1_a_thousand_empty_binary_messages() {
    empty_echoed("9.8.1", &client(true, 0, BINARY, b""), OCTETS, 1000);
}

const PONG: u8 = 0xa;

/// A client PING with a payload is answered, on the bytes the same call writes, with an unmasked
/// PONG carrying that payload; the ping hands nothing up and does not end the stream.
#[test]
fn a_ping_is_answered_with_its_pong() {
    let mut h = Host::new();
    let f = h.accept();
    let said = h.ingest(f, &client(true, 0, PING, b"are you there"));
    let frames = server_frames(&said.wire);
    println!("PROOF ping: the door wrote {frames:?}");
    assert_eq!(frames, [(PONG, b"are you there".to_vec())]);
    assert!(said.frames.is_empty() && !said.stream_end);
}

/// `limits.request_body_max_bytes` is the inbound message ceiling: a client message past it ends
/// the stream FAILED and the close carries 1009 (Message Too Big); one within it is served.
#[test]
fn a_message_past_the_settings_ceiling_fails_the_stream_with_1009() {
    let mut h = Host::with_settings(br#"{"limits.request_body_max_bytes": 64}"#);
    let f = h.accept();
    let said = h.ingest(f, &client(true, 0, BINARY, &[7; 64]));
    assert_eq!(
        said.frames,
        [(vec![7; 64], OCTETS)],
        "a message at the ceiling"
    );
    let (r, said) = h.ingest_answer(f, &client(true, 0, BINARY, &[7; 65]));
    assert_eq!(
        r,
        Outcome::Ready,
        "the violation ends the frames, it is no fault"
    );
    println!(
        "PROOF ceiling: frames {:?} failed {}",
        said.frames, said.failed
    );
    assert!(
        said.frames.is_empty(),
        "the oversize message is never handed up"
    );
    assert!(
        said.stream_end && said.ended && said.failed,
        "the stream ends failed"
    );
    let closed = h.finish(f, CLOSE_NORMAL);
    assert_eq!(close_code(&server_frames(&closed.wire)), Some(1009));
}

/// Every frame fits independently; the ceiling still bounds their assembled message.
#[test]
fn fragmented_messages_share_the_settings_ceiling() {
    let mut h = Host::with_settings(br#"{"limits.request_body_max_bytes": 64}"#);
    let f = h.accept();
    let first = h.ingest(f, &client(false, 0, BINARY, &[7; 32]));
    assert!(first.frames.is_empty() && !first.stream_end);
    let at_limit = h.ingest(f, &client(true, 0, CONTINUATION, &[7; 32]));
    assert_eq!(at_limit.frames, [(vec![7; 64], OCTETS)]);
    assert!(!at_limit.stream_end);

    let first = h.ingest(f, &client(false, 0, BINARY, &[7; 32]));
    assert!(first.frames.is_empty() && !first.stream_end);
    let (r, over_limit) = h.ingest_answer(f, &client(true, 0, CONTINUATION, &[7; 33]));
    assert_eq!(r, Outcome::Ready);
    assert!(over_limit.frames.is_empty(), "no partial message escapes");
    assert!(over_limit.stream_end && over_limit.ended && over_limit.failed);
    let closed = h.finish(f, CLOSE_NORMAL);
    assert_eq!(close_code(&server_frames(&closed.wire)), Some(1009));
}
