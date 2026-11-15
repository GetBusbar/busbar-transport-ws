// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Fault isolation, secret wiping, and allocation checks for the transport. Allocations and frees
//! are watched by the plugin test facade's one test allocator ([`Watch`]), and the door is entered
//! through the facade's host: core's real admission and dispatcher, with no `unsafe`
//! (SDK-SAFE-TEST-HOST 3.2, 3.4). The claim rows the door's Statement publishes are read in
//! `tests/door.rs`: the facade has no safe Statement view yet.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::frame::{Framed, FramerOut, HostTime, Side};
use crate::transport::WsFramer;
use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FramerOut as DoorOut, FramerSink, FramerYield, IngestIn, SIDE_ACCEPT,
    YIELD_MORE,
};
use busbar_plugin_test::{
    Answer, Buf, Called, Host, Image, Loans, Opened, Pending, Transport, Watch,
};
use tungstenite::protocol::Role;
use tungstenite::{Bytes, Message, WebSocket};

/// THE ONE TEST ALLOCATOR of this crate's unit tests: it counts allocations while armed, and reads
/// a watched block as it is freed.
#[global_allocator]
static WATCH: Watch = Watch::new();

const UPGRADE: &[u8] = b"GET /echo HTTP/1.1\r\nHost: svc.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

/// What one framer call said.
#[derive(Default)]
struct Out {
    wire: Vec<u8>,
    frames: Vec<Vec<u8>>,
    ended: bool,
    /// The layer above fails while it takes a frame.
    panics: bool,
}

impl FramerOut for Out {
    fn send(&mut self, bytes: &[u8]) {
        self.wire.extend_from_slice(bytes);
    }
    fn frame(&mut self, piece: Framed<'_>) {
        assert!(!self.panics, "the layer above failed while it took a frame");
        self.frames.push(piece.bytes.to_vec());
    }
    fn end(&mut self) {
        self.ended = true;
    }
    fn now(&self) -> HostTime {
        HostTime { unix_nanos: 1 }
    }
}

/// A client's binary message `hi`, masked with the all-zero key.
const HI: &[u8] = &[0x82, 0x82, 0, 0, 0, 0, b'h', b'i'];

/// An accepted framing past its upgrade.
fn accepted(f: &WsFramer) -> u64 {
    let mut out = Out::default();
    let s = f
        .open(Side::Accept, "", &mut out)
        .expect("an accepted framing opens");
    f.ingest(s, UPGRADE, false, &mut out)
        .expect("the upgrade is answered");
    assert!(out.wire.starts_with(b"HTTP/1.1 101"), "switching protocols");
    s
}

/// What a dial to `target` writes first: its upgrade request.
fn opening(target: &str) -> String {
    let f = WsFramer::new(0);
    let mut out = Out::default();
    let opened = f.open(Side::Dial, target, &mut out);
    assert!(opened.is_ok(), "a dial to {target} opens: {opened:?}");
    String::from_utf8_lossy(&out.wire).into_owned()
}

/// IPv6 literal targets locate with bracketed addresses.
#[test]
fn an_ipv6_literal_target_locates_bracketed() {
    let f = WsFramer::new(0);
    let at = f.locate("ws://[::1]:8080/x").expect("a ws URL locates");
    assert_eq!((at.host.as_str(), at.port), ("::1", 8080));
    let at = f
        .locate("wss://[2001:db8::1]/x")
        .expect("a wss URL locates");
    assert_eq!((at.host.as_str(), at.port), ("2001:db8::1", 443));
    assert!(at.secure);
    let at = f.locate("ws://svc.test/x").expect("a name locates");
    assert_eq!(
        (at.host.as_str(), at.port),
        ("svc.test", 80),
        "a name is never bracketed"
    );
}

/// An IPv6 literal target opens a dial with the expected request and Host field.
#[test]
fn an_ipv6_literal_target_dials() {
    let request = opening("ws://[::1]:8080/x");
    assert!(request.starts_with("GET /x HTTP/1.1\r\n"), "{request}");
    assert!(request.contains("\r\nHost: [::1]:8080\r\n"), "{request}");
}

/// A dial sends the Host field as stated in its target.
#[test]
fn a_dial_sends_the_host_as_the_target_writes_it() {
    let request = opening("wss://api.example/v1/realtime?model=m");
    assert!(
        request.starts_with("GET /v1/realtime?model=m HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains("\r\nHost: api.example\r\n"), "{request}");
    let request = opening("ws://svc.test:8080/x");
    assert!(request.contains("\r\nHost: svc.test:8080\r\n"), "{request}");
}

/// A carrier ending without a close frame fails the stream.
#[test]
fn a_carrier_end_without_a_close_ends_the_stream_failed() {
    const WHY: &str = "the carrier ended with no WebSocket closing handshake";
    let f = WsFramer::new(0);
    let s = accepted(&f);
    let mut out = Out::default();
    let r = f.ingest(s, HI, true, &mut out);
    assert!(
        r.is_ok(),
        "a dropped connection is not a framing failure: {r:?}"
    );
    assert_eq!(
        out.frames,
        [b"hi".to_vec()],
        "the message before it is handed up"
    );
    assert!(out.ended, "and the stream ends");
    assert_eq!(f.failure(s), Some(WHY), "failed, not whole");

    let s = accepted(&f);
    let mut out = Out::default();
    let r = f.ingest(s, &[], true, &mut out);
    assert!(r.is_ok(), "an end with nothing before it: {r:?}");
    assert!(out.ended);
    assert_eq!(f.failure(s), Some(WHY));

    let s = accepted(&f);
    let mut out = Out::default();
    let r = f.ingest(s, &[0x02, 0x82, 0, 0, 0, 0, b'h', b'i'], true, &mut out);
    assert!(r.is_ok(), "{r:?}");
    assert!(
        out.ended && out.frames.is_empty(),
        "no partial message is handed up"
    );
    assert_eq!(f.failure(s), Some(WHY));
}

/// A panic in one framing leaves other framings usable.
#[test]
fn a_panic_in_one_framing_leaves_the_others_working() {
    let f = WsFramer::new(0);
    let a = accepted(&f);
    let b = f
        .open(Side::Accept, "", &mut Out::default())
        .expect("a second framing opens");
    let mut failing = Out {
        panics: true,
        ..Out::default()
    };
    let hit = catch_unwind(AssertUnwindSafe(|| f.ingest(a, HI, false, &mut failing)));
    assert!(hit.is_err(), "the layer above panicked inside framing a");

    let mut out = Out::default();
    let other = catch_unwind(AssertUnwindSafe(|| f.ingest(b, UPGRADE, false, &mut out)));
    assert!(
        matches!(other, Ok(Ok(()))),
        "framing b still works after framing a panicked"
    );
    assert!(
        out.wire.starts_with(b"HTTP/1.1 101"),
        "and answers its upgrade"
    );
    let later = catch_unwind(AssertUnwindSafe(|| f.emit(b, b"ok", true, false, &mut out)));
    assert!(matches!(later, Ok(Ok(()))), "and writes");
}

/// Whether the block at `at` (its first `len` bytes known initialized) no longer held `secret`
/// when `free` freed it: `Some(true)` freed wiped, `Some(false)` freed with the secret in it,
/// `None` not freed by `free`.
pub(crate) fn freed_wiped(
    at: *const u8,
    len: usize,
    secret: &'static [u8],
    free: impl FnOnce(),
) -> Option<bool> {
    let freed = WATCH.armed(secret, || {
        WATCH.block(at, len);
        free();
    });
    freed.block.map(|b| !b.canary)
}

/// A roomy sink buffer's bytes.
const ROOM: usize = 64 * 1024;

/// The sink a roomy host lends: wire and frame buffers of `ROOM` bytes, 64 piece slots. Answers
/// the keys to the wire and the frame.
fn roomy(s: &mut Loans<FramerSink>) -> (Buf<u8>, Buf<u8>) {
    let wire = s.wire(ROOM);
    let frame = s.frame(ROOM);
    s.pieces(64);
    s.now_monotonic_ns(3_000_000_000)
        .now_unix_ns(1_790_000_000_000_000_000);
    (wire, frame)
}

/// A framer answer that must be READY with nothing owed: its yield.
fn answered<In>(a: &Answer<'_, In, DoorOut>) -> FramerYield {
    assert_eq!(a.outcome(), Outcome::Ready, "{:?}", a.error());
    let y = a.get(|o| o.yielded);
    assert_eq!(y.flags & YIELD_MORE, 0, "a roomy sink holds it all");
    y
}

/// A framer answered SHORT, which no framer op may.
fn short<In, O>(p: Pending<In, O>) -> ! {
    p.leak_loans();
    panic!("a framer answered SHORT");
}

/// One INGEST of `bytes` on `framing` (none: the bare crossing), its loans built ahead of any
/// measured scope, and the keys to the wire and frame it reads back.
fn ingest_loans(framing: u64, bytes: &[u8]) -> (Loans<IngestIn>, (Buf<u8>, Buf<u8>)) {
    let mut i = Loans::<IngestIn>::new();
    let mut keys = None;
    i.framing(framing).sink(|s| keys = Some(roomy(s)));
    i.bytes(bytes);
    (i, keys.expect("the sink was built"))
}

/// One whole binary message out on `framing`, likewise.
fn emit_loans(framing: u64, message: &[u8]) -> (Loans<EmitIn>, (Buf<u8>, Buf<u8>)) {
    let mut i = Loans::<EmitIn>::new();
    let mut keys = None;
    i.framing(framing)
        .end_of_frame(1)
        .sink(|s| keys = Some(roomy(s)));
    i.bytes(message);
    (i, keys.expect("the sink was built"))
}

/// The `ws` door opened through the facade's host, with one accepted framing past its upgrade.
/// Every crossing is the dispatcher's: its own cost (the frame, the answer's lease, the image's
/// log capture) is the bare crossing measured below, held apart from the framer's.
struct Door {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
    framing: u64,
}

impl Door {
    fn accepted() -> Self {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(Image::<Transport>::linked(crate::door), "ws-faults", b"{}")
            .expect("the ws door opens");
        let mut door = Self {
            t,
            _host: host,
            framing: 0,
        };
        let mut b = Loans::<BeginIn>::new();
        b.side(SIDE_ACCEPT).scheme(SCHEME_PLAIN).sink(|s| {
            roomy(s);
        });
        door.framing = match door.t.call::<{ slot::BEGIN }>(b) {
            Called::Ready(a) => {
                assert_eq!(a.outcome(), Outcome::Ready, "{:?}", a.error());
                a.get(|o| o.framing)
            }
            Called::Pending(p) => short(p),
        };
        let (i, (wire, _)) = ingest_loans(door.framing, UPGRADE);
        match door.t.call::<{ slot::INGEST }>(i) {
            Called::Ready(a) => {
                let y = answered(&a);
                let len = usize::try_from(y.wire_len).expect("a wire length");
                assert!(a.read(&wire)[..len].starts_with(b"HTTP/1.1 101"));
            }
            Called::Pending(p) => short(p),
        }
        door
    }

    /// Allocations per crossing, in steady state, on this thread: 64 to warm up, then `ROUNDS`
    /// counted. Each crossing's loans are built before the counted scope: building them is the
    /// test's cost, not the door's.
    fn per_crossing<I, K>(
        &mut self,
        prepare: impl Fn(u64) -> (Loans<I>, K),
        cross: impl Fn(&mut Opened<Transport>, Loans<I>, &K),
    ) -> f64 {
        for _ in 0..64 {
            let (loans, keys) = prepare(self.framing);
            cross(&mut self.t, loans, &keys);
        }
        let mut prepared: Vec<(Loans<I>, K)> = (0..ROUNDS).map(|_| prepare(self.framing)).collect();
        let t = &mut self.t;
        let counted = WATCH.armed_here(b"", || {
            while let Some((loans, keys)) = prepared.pop() {
                cross(&mut *t, loans, &keys);
            }
        });
        counted.allocs as f64 / ROUNDS as f64
    }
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

const ROUNDS: usize = 256;

/// Allocations per call of `op`, in steady state, on this thread.
fn per_call<T>(state: &mut T, op: &mut dyn FnMut(&mut T)) -> f64 {
    for _ in 0..64 {
        op(state);
    }
    let counted = WATCH.armed_here(b"", || {
        for _ in 0..ROUNDS {
            op(state);
        }
    });
    counted.allocs as f64 / ROUNDS as f64
}

/// An in-memory socket for the protocol library alone, read and written as the framer's pipe is.
#[derive(Default)]
struct Socket {
    inbound: VecDeque<u8>,
    outbound: Vec<u8>,
}

impl Read for Socket {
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

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Steady-state framing adds no allocation of its own per message.
#[test]
fn a_steady_framing_adds_no_allocation_of_its_own_per_message() {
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

    let mut door = Door::accepted();

    let crossing = door.per_crossing(
        |framing| ingest_loans(framing, &[]),
        |t, i, _| match t.call::<{ slot::INGEST }>(i) {
            Called::Ready(a) => assert_eq!(answered(&a).pieces_len, 0),
            Called::Pending(p) => short(p),
        },
    );
    let inbound = door.per_crossing(
        |framing| ingest_loans(framing, &frame),
        |t, i, (_, text)| match t.call::<{ slot::INGEST }>(i) {
            Called::Ready(a) => {
                assert_eq!(answered(&a).pieces_len, 1, "one message, one piece");
                assert_eq!(&a.read(text)[..32], TEXT);
            }
            Called::Pending(p) => short(p),
        },
    );
    let outbound = door.per_crossing(
        |framing| emit_loans(framing, &message),
        |t, i, _| match t.call::<{ slot::EMIT }>(i) {
            Called::Ready(a) => assert!(answered(&a).wire_len > 32, "the message goes out"),
            Called::Pending(p) => short(p),
        },
    );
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

/// A response head arriving in small pieces is not copied on every call.
#[test]
fn a_dribbled_answer_head_is_not_copied_per_call() {
    let f = WsFramer::new(0);
    let mut out = Out::default();
    let s = f
        .open(Side::Dial, "ws://svc.test/x", &mut out)
        .expect("the dial opens");
    let mut dial = (f, s, true);
    let head = b"HTTP/1.1 101 Switching Protocols\r\nX-Pad: ";
    let per = per_call(&mut dial, &mut |(f, s, first)| {
        let chunk: &[u8] = if std::mem::take(first) {
            head
        } else {
            &[b'a'; 130]
        };
        f.ingest(*s, chunk, false, &mut Out::default())
            .expect("the head is not whole yet");
    });
    println!("PROOF allocations per dribbled call: {per}");
    assert!(per < 0.25, "a dribbled call costs {per} allocations");
}

/// Emit after the peer's close reports the connection closed.
#[test]
fn an_emit_after_the_peers_close_finds_the_connection_closed() {
    use busbar_contract::transport::wire::TransportError;
    let f = WsFramer::new(0);
    let mut out = Out::default();
    let s = f
        .open(Side::Dial, "ws://svc.test/x", &mut out)
        .expect("the dial opens");
    let request = String::from_utf8(std::mem::take(&mut out.wire)).expect("a request");
    let key = request
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .expect("a key");
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        tungstenite::handshake::derive_accept_key(key.as_bytes())
    );
    f.ingest(s, answer.as_bytes(), false, &mut out)
        .expect("the upgrade completes");

    let mut closed = Out::default();
    f.ingest(s, &[0x88, 0x02, 0x03, 0xe8], false, &mut closed)
        .expect("the far end closes");
    assert!(closed.ended);
    let r = f.emit(s, b"late", true, false, &mut out);
    assert_eq!(r, Err(TransportError::Closed));
}

/// The pipe containing a dial's upgrade request is freed and wiped after handover.
#[test]
fn the_pipe_that_wrote_the_upgrade_request_is_freed_and_wiped_on_linux() {
    const SECRET: &[u8] = b"Bearer sk-start-secret";
    let f = WsFramer::new(0);
    let mut out = Out::default();
    let s = f
        .open_with(
            Side::Dial,
            "ws://svc.test/x",
            &[("authorization".to_string(), SECRET.to_vec())],
            &mut out,
        )
        .expect("the dial opens");
    assert!(out.wire.windows(SECRET.len()).any(|w| w == SECRET), "sent");
    let (ptr, cap) = f.outbound_block(s).expect("a pipe");

    let initialized = out.wire.len();
    assert!(
        cap >= initialized,
        "the block that held the complete request"
    );
    assert_eq!(
        freed_wiped(ptr, initialized, SECRET, || f.forget(s)),
        Some(true),
        "the pipe is freed, and wiped before it is"
    );
}

#[test]
fn a_wipe_observer_requires_a_real_free_and_complete_read_of_the_initialized_prefix() {
    use zeroize::Zeroize;
    const SECRET: &[u8] = b"observer-secret";
    let mut payload = Vec::with_capacity(16384);
    payload.resize(8193, b'!');
    payload[4090..4090 + SECRET.len()].copy_from_slice(SECRET);
    let (at, len) = (payload.as_ptr(), payload.len());
    assert_eq!(
        freed_wiped(at, len, SECRET, || {}),
        None,
        "registration is not a free"
    );
    payload.zeroize();
    assert_eq!(freed_wiped(at, len, SECRET, || drop(payload)), Some(true));
}

#[test]
fn an_unwiped_old_secret_is_detected_after_clear_and_a_shorter_initialized_reuse() {
    const SECRET: &[u8] = b"observer-secret";
    let mut payload = Vec::with_capacity(16384);
    payload.resize(8193, b'!');
    payload[4090..4090 + SECRET.len()].copy_from_slice(SECRET);
    // The greatest prefix known initialized is watched: the reuse below writes less of it.
    let (at, len) = (payload.as_ptr(), payload.len());
    let freed = freed_wiped(at, len, SECRET, || {
        payload.clear();
        payload.extend_from_slice(&[0; 32]);
        drop(payload);
    });
    assert_eq!(freed, Some(false));
}

#[test]
fn a_watched_growth_observes_the_actual_old_free_before_the_new_payload_is_wiped() {
    use zeroize::Zeroize;
    const SECRET: &[u8] = b"observer-secret";
    let mut payload = SECRET.to_vec();
    let (at, len) = (payload.as_ptr(), payload.len());
    assert_eq!(
        freed_wiped(at, len, SECRET, || payload.reserve(4096)),
        Some(false),
        "the growth frees the old block unwiped"
    );
    let (at, len) = (payload.as_ptr(), payload.len());
    let freed = freed_wiped(at, len, SECRET, || {
        payload.zeroize();
        drop(payload);
    });
    assert_eq!(freed, Some(true));
}

#[test]
fn validating_opening_credentials_allocates_no_value_copy() {
    let mut empty = vec![("authorization".to_owned(), Vec::new())];
    let mut credential = vec![("authorization".to_owned(), vec![b'x'; 128])];
    let mut validate = |fields: &mut Vec<(String, Vec<u8>)>| {
        std::hint::black_box(crate::transport::carries_all(fields));
    };
    let baseline = per_call(&mut empty, &mut validate);
    let populated = per_call(&mut credential, &mut validate);
    assert_eq!(
        populated, baseline,
        "validation must not allocate a credential copy"
    );
}

#[test]
fn opening_value_validation_matches_the_http_byte_grammar() {
    use tungstenite::http::HeaderValue;
    for byte in 0..=u8::MAX {
        let fields = vec![("authorization".to_owned(), vec![byte])];
        assert_eq!(
            crate::transport::carries_all(&fields),
            HeaderValue::from_bytes(&[byte]).is_ok(),
            "byte {byte}"
        );
    }
}
