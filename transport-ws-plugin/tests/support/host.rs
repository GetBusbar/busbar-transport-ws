// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TEST-ONLY HOST for this repo's `ws` door, on the plugin test facade: the door's linked image
//! is opened through the loader's real admission and dispatcher with no `unsafe`, and a framing is
//! driven as the connector drives one (SDK-SAFE-TEST-HOST 11.2): BEGIN, then INGEST and EMIT, a
//! `YIELD_MORE` re-call until the framer has said it all, TIMER at its deadline, FINISH. The sockets
//! are the test's own: no carrier plugin, no plane and no core binary. Never shipped.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, FramerYield,
    FramingIn, IngestIn, CLOSE_NORMAL, EMIT_TEXT, PIECE_END, PIECE_END_OF_FRAME, PIECE_FIELDS,
    PIECE_STREAM_FAILED, PIECE_TEXT, SIDE_ACCEPT, YIELD_ENDED, YIELD_HAS_DEADLINE, YIELD_MORE,
};
use busbar_plugin_test::target::stream::{FRAME_CAP, HEADS_CAP, PIECES_CAP, WIRE_CAP};
use busbar_plugin_test::{Buf, Called, Host, Image, Loans, Opened, Transport};
use busbar_transport_ws_plugin::linked;

/// The stream a dialled framing's one exchange rides (the connector's `EXCHANGE_STREAM`).
pub const EXCHANGE_STREAM: u64 = 1;

/// One frame piece, its bytes copied out of the frame buffer.
#[derive(Debug, Clone)]
pub struct Piece {
    pub stream: u64,
    pub flags: u16,
    pub bytes: Vec<u8>,
}

impl Piece {
    /// A message payload piece: not a field block, not a failure, not the stream's end.
    pub fn is_payload(&self) -> bool {
        self.flags & (PIECE_FIELDS | PIECE_STREAM_FAILED | PIECE_END) == 0
    }
}

/// What one op said, every `YIELD_MORE` re-call merged in.
#[derive(Debug, Default)]
pub struct Step {
    pub wire: Vec<u8>,
    pub pieces: Vec<Piece>,
    /// The framer said no frame follows (`YIELD_ENDED`).
    pub ended: bool,
    /// When to call TIMER, on the host's monotonic clock ([`now_ns`]).
    pub deadline: Option<u64>,
}

/// One op of the framer's slots.
enum Op<'a> {
    Begin {
        side: u32,
        target: &'a str,
    },
    Ingest {
        bytes: &'a [u8],
        end: bool,
    },
    Emit {
        stream: u64,
        bytes: &'a [u8],
        text: bool,
    },
    Timer,
    Finish {
        reason: u32,
    },
}

/// The keys to the sink's buffers a crossing reads back.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// One READY answer.
struct Yielded {
    wire: Vec<u8>,
    pieces: Vec<Piece>,
    flags: u32,
    deadline: u64,
    framing: u64,
}

/// The host's monotonic clock, nanoseconds, never zero (a zero deadline means none).
pub fn now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let since = EPOCH.get_or_init(Instant::now).elapsed().as_nanos();
    u64::try_from(since).unwrap_or(u64::MAX).saturating_add(1)
}

fn unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// The first `n` of `values`; empty when `n` is past them.
fn first<T>(values: &[T], n: u64) -> &[T] {
    usize::try_from(n)
        .ok()
        .and_then(|n| values.get(..n))
        .unwrap_or_default()
}

/// Copies what a framer answer wrote, while its lease is held.
fn answered<In>(called: Called<'_, In, FramerOut>, keys: Keys) -> Result<Yielded, String> {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            return Err("the framer answered SHORT".to_owned());
        }
    };
    if a.outcome() != Outcome::Ready {
        let text = a
            .error()
            .map(|e| String::from_utf8_lossy(e).into_owned())
            .unwrap_or_default();
        return Err(format!("{:?}: {text}", a.outcome()));
    }
    let y: FramerYield = a.get(|o| o.yielded);
    let frame = first(a.read(&keys.frame), y.frame_len);
    let pieces = first(a.read(&keys.pieces), u64::from(y.pieces_len))
        .iter()
        .map(|p| Piece {
            stream: p.stream,
            flags: p.flags,
            bytes: usize::try_from(p.offset)
                .ok()
                .zip(usize::try_from(p.len).ok())
                .and_then(|(at, len)| frame.get(at..at.checked_add(len)?))
                .unwrap_or_default()
                .to_vec(),
        })
        .collect();
    Ok(Yielded {
        wire: first(a.read(&keys.wire), y.wire_len).to_vec(),
        pieces,
        flags: y.flags,
        deadline: y.next_deadline_ns,
        framing: a.get(|o| o.framing),
    })
}

/// One crossing of `op`: its `in` built from loans, the sink the connector's initial sizes. On a
/// re-call (`!fresh`) no bytes are lent.
fn cross_once(
    t: &mut Opened<Transport>,
    op: &Op<'_>,
    fresh: bool,
    framing: u64,
) -> Result<Yielded, String> {
    let (now, unix) = (now_ns(), unix_ns());
    let mut keys = None;
    let sink = |s: &mut Loans<FramerSink>| {
        keys = Some(Keys {
            wire: s.wire(WIRE_CAP),
            frame: s.frame(FRAME_CAP),
            pieces: s.pieces(PIECES_CAP),
        });
        s.heads(HEADS_CAP);
        s.now_monotonic_ns(now).now_unix_ns(unix);
    };
    let facts_size = u32::try_from(std::mem::size_of::<ConnFacts>()).expect("ConnFacts is small");
    match op {
        Op::Begin { side, target } => {
            let mut i = Loans::<BeginIn>::new();
            i.side(*side).scheme(SCHEME_PLAIN).target(target).sink(sink);
            i.facts(|l| {
                l.push(|f| {
                    f.size(facts_size);
                    f.claim("ws");
                });
            });
            let called = t.call::<{ slot::BEGIN }>(i);
            answered(called, keys.expect("the sink was built"))
        }
        Op::Ingest { bytes, end } => {
            let mut i = Loans::<IngestIn>::new();
            i.framing(framing).sink(sink);
            if fresh {
                i.bytes(bytes);
                i.end(u32::from(*end));
            }
            let called = t.call::<{ slot::INGEST }>(i);
            answered(called, keys.expect("the sink was built"))
        }
        Op::Emit {
            stream,
            bytes,
            text,
        } => {
            let mut i = Loans::<EmitIn>::new();
            i.framing(framing).stream(*stream).sink(sink);
            if fresh {
                i.bytes(bytes);
                i.end_of_frame(1).flags(if *text { EMIT_TEXT } else { 0 });
            }
            let called = t.call::<{ slot::EMIT }>(i);
            answered(called, keys.expect("the sink was built"))
        }
        Op::Timer => {
            let mut i = Loans::<FramingIn>::new();
            i.framing(framing).sink(sink);
            let called = t.call::<{ slot::TIMER }>(i);
            answered(called, keys.expect("the sink was built"))
        }
        Op::Finish { reason } => {
            let mut i = Loans::<FinishIn>::new();
            i.framing(framing).reason(*reason).sink(sink);
            let called = t.call::<{ slot::FINISH }>(i);
            answered(called, keys.expect("the sink was built"))
        }
    }
}

/// An open `ws` door with one framing begun on it.
pub struct Session {
    // Dropped first (CLOSE runs), then the host that bound it.
    door: Opened<Transport>,
    _host: Host,
    framing: u64,
}

impl Session {
    /// Opens the linked `ws` door and BEGINs a framing on `side` (dialling `target`, or accepting
    /// with none), with the claim `ws` and a plain scheme. The first answer comes with it.
    pub fn begin(side: u32, target: &str) -> Result<(Self, Step), String> {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let door = host
            .open(
                Image::<Transport>::linked(linked::door),
                "ws-test-host",
                b"{}",
            )
            .map_err(|e| format!("the ws door would not open: {e:?}"))?;
        let mut session = Self {
            door,
            _host: host,
            framing: 0,
        };
        let step = session.run(&Op::Begin { side, target })?;
        Ok((session, step))
    }

    /// One op, every `YIELD_MORE` re-call merged in: the same op with no new bytes (a BEGIN's
    /// re-call is TIMER, as the connector's is).
    fn run(&mut self, op: &Op<'_>) -> Result<Step, String> {
        let mut step = Step::default();
        let mut again = false;
        for _ in 0..100_000 {
            let call = if again && matches!(op, Op::Begin { .. }) {
                &Op::Timer
            } else {
                op
            };
            let y = cross_once(&mut self.door, call, !again, self.framing)?;
            if matches!(op, Op::Begin { .. }) && !again {
                self.framing = y.framing;
            }
            step.wire.extend_from_slice(&y.wire);
            step.pieces.extend(y.pieces);
            step.ended |= y.flags & YIELD_ENDED != 0;
            if y.flags & YIELD_HAS_DEADLINE != 0 {
                step.deadline = Some(y.deadline);
            }
            if y.flags & YIELD_MORE == 0 {
                return Ok(step);
            }
            again = true;
        }
        Err("a re-call never ran dry".to_owned())
    }

    /// INGEST what the socket read (`end`: the peer is gone).
    pub fn ingest(&mut self, bytes: &[u8], end: bool) -> Result<Step, String> {
        self.run(&Op::Ingest { bytes, end })
    }

    /// One whole message out on `stream`.
    pub fn emit(&mut self, stream: u64, bytes: &[u8], text: bool) -> Result<Step, String> {
        self.run(&Op::Emit {
            stream,
            bytes,
            text,
        })
    }

    /// TIMER, at the deadline the framer stated.
    pub fn timer(&mut self) -> Result<Step, String> {
        self.run(&Op::Timer)
    }

    /// FINISH the framing with `reason`.
    pub fn finish(&mut self, reason: u32) -> Result<Step, String> {
        self.run(&Op::Finish { reason })
    }
}

/// Serve one accepted socket until the door ends the framing or the session handler is done:
/// `reply(whole message, text)` answers each whole message with what to send, whether it is text,
/// and whether the session ends after it.
pub fn serve(mut socket: TcpStream, reply: impl Fn(&[u8], bool) -> (Vec<u8>, bool, bool)) {
    let Ok((mut session, mut pending)) = Session::begin(SIDE_ACCEPT, "") else {
        return;
    };
    let mut buf = vec![0_u8; 64 * 1024];
    let mut message: Vec<u8> = Vec::new();
    let mut text = false;
    let mut deadline: Option<u64> = None;
    let mut done = false;
    loop {
        if !pending.wire.is_empty() && socket.write_all(&pending.wire).is_err() {
            return;
        }
        if let Some(at) = pending.deadline {
            deadline = Some(at);
        }
        for piece in std::mem::take(&mut pending.pieces) {
            if !piece.is_payload() {
                continue;
            }
            if message.is_empty() {
                text = piece.flags & PIECE_TEXT != 0;
            }
            message.extend_from_slice(&piece.bytes);
            if piece.flags & PIECE_END_OF_FRAME == 0 {
                continue;
            }
            let whole = std::mem::take(&mut message);
            let (out, out_text, ends) = reply(&whole, text);
            match session.emit(piece.stream, &out, out_text) {
                Ok(sent) => {
                    if !sent.wire.is_empty() && socket.write_all(&sent.wire).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
            if ends {
                done = true;
            }
        }
        if pending.ended || done {
            if let Ok(closing) = session.finish(CLOSE_NORMAL) {
                let _ = socket.write_all(&closing.wire);
            }
            let _ = socket.shutdown(Shutdown::Write);
            return;
        }
        if let Some(at) = deadline {
            let left = at.saturating_sub(now_ns());
            if left == 0 {
                deadline = None;
                match session.timer() {
                    Ok(step) => pending = step,
                    Err(_) => return,
                }
                continue;
            }
            let wait = Duration::from_nanos(left).max(Duration::from_millis(1));
            let _ = socket.set_read_timeout(Some(wait));
        } else {
            let _ = socket.set_read_timeout(None);
        }
        pending = match socket.read(&mut buf) {
            Ok(0) => {
                let _ = session.ingest(&[], true);
                return;
            }
            Ok(n) => match session.ingest(&buf[..n], false) {
                Ok(step) => step,
                Err(_) => return,
            },
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                // The read timed out at the deadline: nothing new arrived, so TIMER is due.
                Step::default()
            }
            Err(_) => {
                let _ = session.ingest(&[], true);
                return;
            }
        };
    }
}
