// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One WebSocket conn: the session `Transport::begin` returns (IF §8.7). It holds the protocol machine
//! (`tungstenite`, sync, over an in-memory [`Pipe`]) and a queue of the records the next answer owes core.
//! Every method does its protocol work, pushes [`Item`]s, and the caller (`crate::Ws`) writes as many as
//! the answer buffer takes with [`Session::flush`]; what does not fit stays queued, reading is paused, and a
//! WAKE_AT brings the `timer` call that writes the rest, so no answer ever exceeds core's `max_out` and no
//! side buffers without bound.
//!
//! The stream core sees is stream 1 (RFC 6455 carries one message stream per connection). Server role: the
//! conn was adopted from an upgrade, the 101 is `begin`'s first WRITE. Client role: `emit(E_HEAD)` on stream 0
//! opens stream 1 (STREAM_OPENED) and writes the request; the answer's head becomes STREAM_HEAD.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{Hash, Host, HostExt};
use busbar_plugin_abi::records::{tag as rec, Full, Out, U32Rec, Writer};
use busbar_plugin_abi::transport::{
    self as t, tag, CloseRec, StreamBody, StreamFlow, StreamHead, StreamReset, WakeAt, CLOSE_ABORT,
    CLOSE_GRACEFUL, CR_CAPACITY_EXHAUSTED, CR_DRAIN, CR_NORMAL, CR_POISONED, CR_REVOKED,
    CR_TIMEOUT, CR_TRANSPORT_FAILED, E_BODY, E_CLOSE, E_END, E_HEAD, E_REFUSE, E_REFUSE_HEAD_SENT,
    E_RESET, E_TRAILERS, MSG_BINARY, MSG_FIN, MSG_TEXT, RESET_STALLED, SH_END_STREAM,
};
use tungstenite::error::ProtocolError;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, MaskSource, Role, WebSocketConfig};
use tungstenite::{Bytes, Error as WsError, Message, WebSocket};

use crate::handshake::{self, Dechunk};
use crate::scan::TextScan;

/// The one stream a WebSocket conn carries.
pub(crate) const STREAM: u64 = 1;

/// How much the protocol machine reads from its pipe at once, and the read buffer a session starts with
/// (4 KiB measured best: the library zero-fills this much before every read).
const READ_CHUNK: usize = 4 * 1024;

/// The most whole messages a dial holds while its handshake has not completed.
pub(crate) const MAX_HELD_MESSAGES: usize = 64;

/// Body bytes held for core before reading stops (a paused conn): bounds what a slow `max_out` drain buffers.
const HIGH_WATER: usize = 1 << 20;

/// The largest piece one record carries: a message or a write is cut into records this size, so every record
/// fits any `max_out` core grants.
const PIECE: usize = 32 * 1024;

/// The answer bytes below which a queue always fits one answer (every OutBuf has 4 KiB before it grows,
/// IF §6.4 step 2), so no wake is asked for.
const FITS: usize = 3 * 1024;

/// The close reason a refusal sends is cut to this many bytes (RFC 6455 section 5.5: a control frame carries
/// at most 125, two of them the code).
const REASON_MAX: usize = 123;

/// One record the next answer owes core.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Item {
    /// Bytes for the far end.
    Write(Vec<u8>),
    /// A stream's head: nested head records.
    Head { end: bool, records: Vec<u8> },
    /// A message fragment, flags as STREAM_BODY's.
    Body { flags: u32, bytes: Vec<u8> },
    /// The stream ended cleanly.
    End,
    /// The stream ended failed with this code.
    Reset(u32),
    /// The stream a client `emit(E_HEAD)` opened.
    Opened,
    /// Close the conn.
    Close { abort: bool },
}

impl Item {
    fn weight(&self) -> usize {
        match self {
            Item::Write(bytes) | Item::Body { bytes, .. } | Item::Head { records: bytes, .. } => {
                bytes.len()
            }
            _ => 0,
        }
    }

    /// Write this item as its record, or `Full` with nothing written.
    fn put(&self, out: &mut Out<'_>) -> Result<(), Full> {
        match self {
            Item::Write(bytes) => out.put(tag::WRITE, bytes),
            Item::Head { end, records } => {
                let head = StreamHead {
                    stream: STREAM,
                    flags: if *end { SH_END_STREAM } else { 0 },
                    _r: 0,
                };
                out.put_pod_tail(tag::STREAM_HEAD, &head, records)
            }
            Item::Body { flags, bytes } => {
                let body = StreamBody {
                    stream: STREAM,
                    flags: *flags,
                    _r: 0,
                };
                out.put_pod_tail(tag::STREAM_BODY, &body, bytes)
            }
            Item::End => out.put_pod(tag::STREAM_END, &StreamFlow { stream: STREAM }),
            Item::Reset(code) => out.put_pod(
                tag::STREAM_RESET,
                &StreamReset {
                    stream: STREAM,
                    code: *code,
                    _r: 0,
                },
            ),
            Item::Opened => out.put_pod(tag::STREAM_OPENED, &StreamFlow { stream: STREAM }),
            Item::Close { abort } => out.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: if *abort { CLOSE_ABORT } else { CLOSE_GRACEFUL },
                    _r: 0,
                },
            ),
        }
    }
}

/// Overwrite `buf` with zeros and empty it: a dialled head can carry credentials.
pub(crate) fn wipe(buf: &mut Vec<u8>) {
    buf.fill(0);
    std::hint::black_box(&mut *buf);
    buf.clear();
}

/// The in-memory stream the protocol machine reads and writes: what core ingested and the machine has not
/// consumed, whether the carrier's end followed it, what the machine wrote and core has not been handed, and
/// the text scan over the open session's inbound bytes.
#[derive(Default)]
pub(crate) struct Pipe {
    inbound: VecDeque<u8>,
    ended: bool,
    outbound: Vec<u8>,
    /// The open session's text payload as it arrives, judged at the first invalid byte ([`TextScan`]).
    scan: Option<TextScan>,
}

impl Pipe {
    /// An empty pipe whose open session's text is judged by `scan`.
    /// Built whole, never by struct update: `Pipe` wipes on drop, so its fields cannot be moved out of a default.
    fn scanning(scan: TextScan) -> Pipe {
        Pipe {
            inbound: VecDeque::new(),
            ended: false,
            outbound: Vec::new(),
            scan: Some(scan),
        }
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.inbound.is_empty() {
            return if self.ended {
                Ok(0)
            } else {
                Err(std::io::ErrorKind::WouldBlock.into())
            };
        }
        let n = buf.len().min(self.inbound.len());
        let (front, back) = self.inbound.as_slices();
        let a = n.min(front.len());
        buf[..a].copy_from_slice(&front[..a]);
        buf[a..n].copy_from_slice(&back[..n - a]);
        self.inbound.drain(..n);
        Ok(n)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Pipe {
    /// Wipe what a session buffered, however it ends: consumed bytes stay in the ring's spare capacity, so zero
    /// every slot of the allocation and keep the stores observable.
    fn drop(&mut self) {
        let capacity = self.inbound.capacity();
        self.inbound.clear();
        self.inbound.resize(capacity, 0);
        std::hint::black_box(&mut self.inbound);
        wipe(&mut self.outbound);
    }
}

/// Mask bytes a dialled session may hold: [`Session::stock`] tops the stock up to this from the host, and a
/// frame takes four.
const MASK_STOCK: usize = 4096;

/// The stock level under which the next call tops it up: a call that sends more than this many frames
/// (one mask each) fails closed rather than draw from nothing.
const MASK_LOW: usize = 2048;

/// The frame masks a dialled end's protocol machine draws (RFC 6455 section 5.3): the host's random bytes, drawn
/// at the start of each call that holds the host (the tungstenite fork's `MaskSource`), so no frame is masked by a
/// crate's own generator and the library links no `rand`. Shared between the session, which fills it, and the
/// machine, which takes four bytes per client frame; it fails the send when it runs dry, never a short or
/// repeated mask.
#[derive(Clone, Default)]
struct Masks(Arc<Mutex<VecDeque<u8>>>);

impl Masks {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<u8>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl MaskSource for Masks {
    fn fill(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut stock = self.lock();
        if stock.len() < buf.len() {
            return Err(std::io::Error::other("ws: the mask stock ran out"));
        }
        for byte in buf {
            *byte = stock.pop_front().unwrap_or_default();
        }
        Ok(())
    }
}

/// The test harness's seed (`test-seeded`; never in a shipped build, where the handshake key and every
/// frame's mask stay random as RFC 6455 section 5.3 requires): a dial's key is fixed and a dialled end's frames
/// carry the all-zero mask, so the bytes a scripted dial writes are the same every run.
#[cfg(feature = "test-seeded")]
pub(crate) mod seeded {
    /// The handshake key a seeded dial sends (RFC 6455 section 1.3's own example).
    pub(crate) const KEY: &str = concat!("dGhlIHNhbXBs", "ZSBub25jZQ==");
}

/// The protocol machine's configuration under the message ceiling `max` (`0` = none: the library's defaults).
fn config_for(max: usize) -> WebSocketConfig {
    let config = WebSocketConfig::default().read_buffer_size(READ_CHUNK);
    if max > 0 {
        config.max_message_size(Some(max)).max_frame_size(Some(max))
    } else {
        config
    }
}

/// The RFC 6455 close code an `E_CLOSE` reason puts on the wire (IF §8.7 round 16).
pub(crate) fn close_code_for(reason: u32) -> CloseCode {
    match reason {
        CR_NORMAL | t::CR_PEER_CLOSED => CloseCode::Normal,
        CR_DRAIN => CloseCode::Restart,
        CR_REVOKED => CloseCode::Policy,
        CR_TIMEOUT | CR_CAPACITY_EXHAUSTED => CloseCode::Again,
        CR_POISONED | CR_TRANSPORT_FAILED => CloseCode::Error,
        _ => CloseCode::Error,
    }
}

/// The close code an `E_REFUSE` neutral status maps to (IF §8.7: 4xx 1008, 5xx 1011).
pub(crate) fn close_code_of_status(status: u32) -> CloseCode {
    match status {
        400..=499 => CloseCode::Policy,
        _ => CloseCode::Error,
    }
}

/// The close code an `E_RESET` code puts on the wire: a stall cut asks the peer to retry later, a code the
/// protocol allows goes as given, anything else is a server error.
fn close_code_of_reset(code: u32) -> CloseCode {
    if code == RESET_STALLED {
        return CloseCode::Again;
    }
    match u16::try_from(code).map(CloseCode::from) {
        Ok(c) if (1000..=4999).contains(&u16::from(c)) && c.is_allowed() => c,
        _ => CloseCode::Error,
    }
}

/// The close code a read failure on a LIVE connection fails it with (RFC 6455 section 7.4.1), or `None` when
/// the connection itself is gone and there is no one to tell.
fn failure_code(e: &WsError) -> Option<CloseCode> {
    match e {
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => None,
        WsError::Protocol(_) => Some(CloseCode::Protocol),
        WsError::Utf8(_) => Some(CloseCode::Invalid),
        WsError::Capacity(_) => Some(CloseCode::Size),
        _ => None,
    }
}

/// `text` cut to at most [`REASON_MAX`] bytes at a character boundary.
fn cut(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    let mut end = text.len().min(REASON_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The open protocol machine and what rides it.
struct Open {
    ws: Box<WebSocket<Pipe>>,
    /// The pieces of an outbound message not yet marked complete, and whether it is text.
    message: Vec<u8>,
    text: bool,
    /// The failure that ended the inbound frames (its close code), if the far end broke the protocol or the
    /// carrier ended with no closing handshake (`1006`).
    failed: Option<CloseCode>,
    /// The inbound frames ended: the stream is over for core.
    over: bool,
    /// A close frame of this side's went out.
    closing: bool,
}

/// A dialled conn whose upgrade request went out and whose answer is not whole.
struct Dial {
    /// The `sec-websocket-accept` the 101 must carry, and the subprotocols the request offered.
    expected: String,
    offered: Vec<String>,
    /// Every byte read since the request: the answer's head, then what follows it.
    seen: Vec<u8>,
    ended: bool,
    /// Whole messages written before the 101: (text, bytes).
    held: Vec<(bool, Vec<u8>)>,
    message: Vec<u8>,
    text: bool,
}

/// A dialled conn the far end answered with something other than 101: its head went up as the stream's head,
/// then its body: `left` bytes still to come (its `Content-Length`), a chunked decoder, or every byte until the
/// carrier ends.
struct Answered {
    inbound: VecDeque<u8>,
    ended: bool,
    left: Option<u64>,
    chunked: Option<Box<Dechunk>>,
}

enum State {
    /// A client conn begun, its head not emitted yet.
    Idle,
    Dialling(Dial),
    Answered(Answered),
    Open(Open),
    /// Nothing more is read or written.
    Done,
}

/// Which end of the connection this session is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The conn core adopted from an upgrade.
    Accepted,
    /// The conn core dialled upstream.
    Dialled,
}

/// One WebSocket conn: what `Transport::begin` returns.
pub struct Session {
    end: End,
    state: State,
    max: usize,
    queue: VecDeque<Item>,
    /// Body bytes in `queue`.
    queued: usize,
    paused: bool,
    /// Reading stopped at the high-water mark: more may be held in the machine, and the next pump reads it.
    more: bool,
    /// The masks a dialled end's frames carry (empty and unused on an accepted end).
    masks: Masks,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("queued", &self.queue.len())
            .finish_non_exhaustive()
    }
}

/// What a session needs of the host: the handshake's SHA-1 and its random key. A host crypto error is `?`ed, so
/// it reaches core as a Fail (IF §15.4 rule (f)); tests supply a fixed answer.
pub(crate) trait Crypto {
    /// SHA-1 of `data` (RFC 6455 section 4.2.2's accept).
    fn sha1(&self, data: &[u8]) -> Result<Vec<u8>, Fail>;
    /// The 16 random bytes of a fresh handshake key.
    fn key_bytes(&self) -> Result<[u8; 16], Fail>;
    /// Fill `buf` with random bytes (a client frame's masks, RFC 6455 section 5.3).
    fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail>;
}

impl Crypto for Host {
    fn sha1(&self, data: &[u8]) -> Result<Vec<u8>, Fail> {
        Ok(self.digest(Hash::Sha1, data)?.as_slice().to_vec())
    }
    fn key_bytes(&self) -> Result<[u8; 16], Fail> {
        Ok(self.random::<16>()?)
    }
    fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail> {
        Ok(self.random_into(buf)?)
    }
}

fn protocol(text: &'static str) -> Fail {
    Fail::failed_because(failed::F_PROTOCOL, text)
}

impl Session {
    fn new(end: End, state: State, max: usize) -> Self {
        Session {
            end,
            state,
            max,
            queue: VecDeque::new(),
            queued: 0,
            paused: false,
            more: false,
            masks: Masks::default(),
        }
    }

    /// The session of an accepted upgrade (`ConnInfo::head`, `leftover`): judge the opening, queue the 101,
    /// then read what rode in behind the head as the first frames.
    pub(crate) fn accept(
        h: &impl Crypto,
        head: &[u8],
        leftover: &[u8],
        max: usize,
    ) -> Result<Session, Fail> {
        let upgrade = handshake::read_upgrade(head).map_err(Fail::from)?;
        let digest = h.sha1(&handshake::accept_input(upgrade.key))?;
        let accept = handshake::accept_value(&digest);
        let wire = handshake::response(&accept, &upgrade.respond);
        let pipe = Pipe::scanning(TextScan::masked());
        let ws = WebSocket::from_raw_socket(pipe, Role::Server, Some(config_for(max)));
        let mut session = Session::new(
            End::Accepted,
            State::Open(Open {
                ws: Box::new(ws),
                message: Vec::new(),
                text: false,
                failed: None,
                over: false,
                closing: false,
            }),
            max,
        );
        session.push(Item::Write(wire));
        if !leftover.is_empty() {
            session.ingest(h, leftover)?;
        }
        Ok(session)
    }

    /// Top the dialled end's mask stock up from the host when it runs low: every call that can write a frame
    /// holds the host, so the machine never reaches for a generator of its own. An accepted end sends unmasked
    /// frames and draws nothing. The test seed (`test-seeded`) stocks the all-zero mask instead, so a scripted
    /// dial writes the same bytes every run.
    fn stock(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        if self.end != End::Dialled {
            return Ok(());
        }
        let mut stock = self.masks.lock();
        if stock.len() >= MASK_LOW {
            return Ok(());
        }
        let mut fresh = vec![0_u8; MASK_STOCK - stock.len()];
        #[cfg(not(feature = "test-seeded"))]
        h.mask_bytes(&mut fresh)?;
        #[cfg(feature = "test-seeded")]
        let _ = h;
        stock.extend(fresh.iter());
        wipe(&mut fresh);
        Ok(())
    }

    /// The session of a dialled conn: nothing goes out until `emit(E_HEAD)`.
    pub(crate) fn dialled(max: usize) -> Session {
        Session::new(End::Dialled, State::Idle, max)
    }

    fn push(&mut self, item: Item) {
        self.queued += item.weight();
        self.queue.push_back(item);
    }

    /// Queue `bytes` as WRITE records no larger than [`PIECE`].
    fn push_write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(PIECE) {
            self.push(Item::Write(chunk.to_vec()));
        }
    }

    /// Queue one inbound message as fragments (STREAM_BODY), MSG_FIN on the last.
    fn push_message(&mut self, text: bool, bytes: &[u8]) {
        let kind = if text { MSG_TEXT } else { MSG_BINARY };
        let mut chunks = bytes.chunks(PIECE).peekable();
        if chunks.peek().is_none() {
            self.push(Item::Body {
                flags: kind | MSG_FIN,
                bytes: Vec::new(),
            });
        }
        while let Some(chunk) = chunks.next() {
            let fin = if chunks.peek().is_none() { MSG_FIN } else { 0 };
            self.push(Item::Body {
                flags: kind | fin,
                bytes: chunk.to_vec(),
            });
        }
    }

    /// Hand what the protocol machine wrote to the queue.
    fn drain_machine(&mut self) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        let pipe = open.ws.get_mut();
        if pipe.outbound.is_empty() {
            return;
        }
        let mut wire = std::mem::take(&mut pipe.outbound);
        for chunk in wire.chunks(PIECE) {
            self.queued += chunk.len();
            self.queue.push_back(Item::Write(chunk.to_vec()));
        }
        wipe(&mut wire);
    }

    /// Bytes read from the conn (empty = the carrier's end).
    pub(crate) fn ingest(&mut self, h: &impl Crypto, bytes: &[u8]) -> Result<(), Fail> {
        self.stock(h)?;
        match &mut self.state {
            State::Open(open) => {
                let pipe = open.ws.get_mut();
                if bytes.is_empty() {
                    pipe.ended = true;
                } else {
                    if let Some(scan) = pipe.scan.as_mut() {
                        scan.feed(bytes, true);
                    }
                    pipe.inbound.extend(bytes);
                }
                self.pump();
            }
            State::Dialling(dial) => {
                dial.seen.extend_from_slice(bytes);
                dial.ended |= bytes.is_empty();
                self.answer(h)?;
            }
            State::Answered(answered) => {
                answered.inbound.extend(bytes);
                answered.ended |= bytes.is_empty();
                self.answered_body();
            }
            State::Idle | State::Done => {}
        }
        Ok(())
    }

    /// Read every whole message the machine holds (until the queue is over its high-water mark), queue each
    /// as fragments, and settle the end of the frames.
    fn pump(&mut self) {
        let mut messages: Vec<(bool, Vec<u8>)> = Vec::new();
        let (mut ended, mut queued) = (false, self.queued);
        self.more = false;
        let mut stopped = false;
        {
            let State::Open(open) = &mut self.state else {
                return;
            };
            if open.over {
                open.ws.get_mut().inbound.clear();
                return;
            }
            loop {
                if queued >= HIGH_WATER {
                    stopped = true;
                    break;
                }
                match open.ws.read() {
                    Ok(Message::Binary(b)) => {
                        queued += b.len();
                        messages.push((false, b.to_vec()));
                    }
                    Ok(Message::Text(text)) => {
                        queued += text.len();
                        messages.push((true, text.as_bytes().to_vec()));
                    }
                    Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                    Ok(Message::Close(_)) => {
                        if open.ws.get_ref().scan.as_ref().is_some_and(|s| s.bad_close) {
                            open.failed = Some(CloseCode::Protocol);
                        } else {
                            ended = true;
                        }
                        break;
                    }
                    Err(WsError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                        ended = true;
                        break;
                    }
                    Err(WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake)) => {
                        open.failed = Some(CloseCode::Abnormal);
                        break;
                    }
                    Err(e) => {
                        open.failed = Some(failure_code(&e).unwrap_or(CloseCode::Abnormal));
                        break;
                    }
                }
            }
            if matches!(open.failed, None | Some(CloseCode::Abnormal))
                && open.ws.get_ref().scan.as_ref().is_some_and(|s| s.bad)
            {
                open.failed = Some(CloseCode::Invalid);
            }
            if open.failed.is_some() {
                ended = true;
            }
            // What the machine owes the far end (a pong, the echo of a close) goes out now; a flush that finds the
            // connection gone has no one to tell.
            let _ = open.ws.flush();
        }
        self.more = stopped && !ended;
        for (text, bytes) in messages {
            self.push_message(text, &bytes);
        }
        self.drain_machine();
        if ended {
            self.finish_inbound();
        }
    }

    /// The inbound frames are over: end the stream (clean or failed), answer a failure with its close frame, and
    /// close the conn.
    fn finish_inbound(&mut self) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        if open.over {
            return;
        }
        open.over = true;
        open.ws.get_mut().inbound.clear();
        let failed = open.failed;
        if let Some(code) = failed {
            if code != CloseCode::Abnormal && !open.closing {
                let frame = CloseFrame {
                    code,
                    reason: "".into(),
                };
                let _ = open.ws.close(Some(frame));
                let _ = open.ws.flush();
                open.closing = true;
            }
        }
        self.drain_machine();
        match failed {
            Some(code) => {
                self.push(Item::Reset(u32::from(u16::from(code))));
                self.push(Item::Close {
                    abort: code == CloseCode::Abnormal,
                });
            }
            None => {
                self.push(Item::End);
                self.push(Item::Close { abort: false });
            }
        }
    }

    /// A dialled conn's answer: once its head is whole, either the 101 (open the session, release the held
    /// messages, read what follows as frames) or a refusal (hand the head and body up).
    fn answer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        let State::Dialling(dial) = &mut self.state else {
            return Ok(());
        };
        let answer = match handshake::read_answer(&dial.seen) {
            Ok(Some(answer)) => answer,
            Ok(None) => {
                if dial.ended {
                    return Err(protocol(
                        "ws: the connection ended before the upgrade answered",
                    ));
                }
                return Ok(());
            }
            Err(why) => return Err(protocol(why)),
        };
        if (100..200).contains(&answer.status) && answer.status != 101 {
            // An informational head before the final answer: dropped, the final one follows.
            dial.seen.drain(..answer.head_len);
            return self.answer(h);
        }
        let State::Dialling(dial) = std::mem::replace(&mut self.state, State::Done) else {
            return Ok(());
        };
        let Dial {
            expected,
            offered,
            mut seen,
            ended,
            held,
            ..
        } = dial;
        let rest = seen.split_off(answer.head_len);
        wipe(&mut seen);
        if answer.status == 101 {
            handshake::check_switch(&answer, &expected, &offered).map_err(protocol)?;
            self.push(Item::Head {
                end: false,
                records: head_records(&answer)?,
            });
            let pipe = Pipe::scanning(TextScan::default());
            let mut ws = WebSocket::from_raw_socket(pipe, Role::Client, Some(config_for(self.max)));
            ws.set_mask_source(self.masks.clone());
            self.state = State::Open(Open {
                ws: Box::new(ws),
                message: Vec::new(),
                text: false,
                failed: None,
                over: false,
                closing: false,
            });
            for (text, bytes) in held {
                self.send_message(text, bytes).map_err(|e| *e)?;
            }
            self.drain_machine();
            let State::Open(open) = &mut self.state else {
                return Ok(());
            };
            let pipe = open.ws.get_mut();
            if let Some(scan) = pipe.scan.as_mut() {
                scan.feed(&rest, true);
            }
            pipe.inbound.extend(&rest);
            pipe.ended = ended;
            self.pump();
            return Ok(());
        }
        // Not an upgrade: the answer is the stream's head and body, as the framer's `Answered` phase handed up.
        let bodiless = matches!(answer.status, 100..=199 | 204 | 304);
        let chunked = if bodiless {
            None
        } else {
            match handshake::chunked(&answer) {
                Ok(true) => Some(Box::<Dechunk>::default()),
                Ok(false) => None,
                Err(()) => {
                    return Err(protocol(
                        "ws: the answer's transfer coding is not one this transport reads",
                    ))
                }
            }
        };
        let declared = if bodiless {
            Ok(Some(0))
        } else if chunked.is_some() || answer.all("transfer-encoding").next().is_some() {
            Ok(None)
        } else {
            handshake::content_length(&answer)
        };
        let records = head_records(&answer)?;
        match declared {
            Ok(left) => {
                self.push(Item::Head {
                    end: left == Some(0),
                    records,
                });
                self.state = State::Answered(Answered {
                    inbound: rest.into_iter().collect(),
                    ended,
                    left,
                    chunked,
                });
                self.answered_body();
            }
            Err(()) => {
                self.push(Item::Head { end: true, records });
                self.push(Item::Reset(u32::from(u16::from(CloseCode::Protocol))));
                self.push(Item::Close { abort: true });
            }
        }
        Ok(())
    }

    /// Hand up an answered refusal's body as it arrives, and end the stream at its end.
    fn answered_body(&mut self) {
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut finished = None;
        {
            let State::Answered(a) = &mut self.state else {
                return;
            };
            if a.left == Some(0) && a.chunked.is_none() {
                a.inbound.clear();
                finished = Some(true);
            } else if let Some(decoder) = a.chunked.as_mut() {
                let mut body = Vec::new();
                let fed = decoder.feed(&mut a.inbound, &mut body);
                if !body.is_empty() {
                    bodies.push(body);
                }
                if fed.is_some() || (a.ended && a.inbound.is_empty()) {
                    finished = Some(fed == Some(true));
                }
            } else {
                let avail = a.inbound.len();
                let take = a.left.map_or(avail, |l| {
                    usize::try_from(l).map_or(avail, |l| l.min(avail))
                });
                let body: Vec<u8> = a.inbound.drain(..take).collect();
                if !body.is_empty() {
                    bodies.push(body);
                }
                a.left = a.left.map(|l| l - take as u64);
                if a.left == Some(0) {
                    finished = Some(true);
                } else if a.ended && a.inbound.is_empty() {
                    finished = Some(a.left.is_none());
                }
            }
        }
        for body in bodies {
            for chunk in body.chunks(PIECE) {
                self.push(Item::Body {
                    flags: 0,
                    bytes: chunk.to_vec(),
                });
            }
        }
        if let Some(whole) = finished {
            self.state = State::Done;
            if whole {
                self.push(Item::End);
                self.push(Item::Close { abort: false });
            } else {
                self.push(Item::Reset(u32::from(u16::from(CloseCode::Protocol))));
                self.push(Item::Close { abort: true });
            }
        }
    }

    /// Send one whole message on the open machine.
    fn send_message(&mut self, text: bool, bytes: Vec<u8>) -> Result<(), Box<Fail>> {
        let State::Open(open) = &mut self.state else {
            return Err(Box::new(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "ws: the connection is not open",
            )));
        };
        let message = if text {
            match String::from_utf8(bytes) {
                Ok(text) => Message::Text(text.into()),
                Err(_) => {
                    return Err(Box::new(Fail::refused_because(
                        refused::R_INVALID,
                        "ws: a text message is not UTF-8",
                    )))
                }
            }
        } else {
            Message::Binary(Bytes::from(bytes))
        };
        let sent = open.ws.send(message);
        self.drain_machine();
        sent.map_err(|e| {
            Box::new(match e {
                WsError::Capacity(_) | WsError::Utf8(_) => {
                    Fail::failed_because(failed::F_LIMIT, "ws: the message is over the ceiling")
                }
                _ => Fail::failed_because(failed::F_UNAVAILABLE, "ws: the connection is closed"),
            })
        })
    }

    /// Core sends a piece on `stream`.
    pub(crate) fn emit(
        &mut self,
        h: &impl Crypto,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: &[u8],
    ) -> Result<(), Fail> {
        self.stock(h)?;
        match piece {
            E_HEAD => self.open_request(h, bytes),
            E_BODY => self.body(arg, bytes),
            E_END => {
                self.close_frame(CloseCode::Normal, "");
                Ok(())
            }
            E_TRAILERS => Ok(()),
            E_RESET => {
                self.close_frame(close_code_of_reset(arg), "");
                Ok(())
            }
            E_REFUSE => {
                let _head_sent = arg & E_REFUSE_HEAD_SENT != 0;
                let code = close_code_of_status(arg & 0xFFFF);
                self.close_frame(code, &cut(bytes));
                Ok(())
            }
            E_CLOSE => {
                self.farewell(close_code_for(arg));
                Ok(())
            }
            _ => {
                let _ = stream;
                Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: an emit piece this transport does not know",
                ))
            }
        }
    }

    /// `emit(E_HEAD)` on a dialled conn: write the upgrade request.
    fn open_request(&mut self, h: &impl Crypto, head: &[u8]) -> Result<(), Fail> {
        if self.end == End::Accepted {
            // The 101 went out in `begin`; a head after it states nothing a websocket carries.
            return Ok(());
        }
        if !matches!(self.state, State::Idle) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "ws: a dialled conn opens one stream",
            ));
        }
        let drawn = handshake::key_text(&h.key_bytes()?);
        #[cfg(feature = "test-seeded")]
        let key = {
            drop(drawn);
            seeded::KEY.to_owned()
        };
        #[cfg(not(feature = "test-seeded"))]
        let key = drawn;
        let (mut wire, offered) = handshake::request(head, &key)?;
        let digest = h.sha1(&handshake::accept_input(key.as_bytes()))?;
        let expected = handshake::accept_value(&digest);
        self.push(Item::Opened);
        self.push_write(&wire);
        wipe(&mut wire);
        self.state = State::Dialling(Dial {
            expected,
            offered,
            seen: Vec::new(),
            ended: false,
            held: Vec::new(),
            message: Vec::new(),
            text: false,
        });
        Ok(())
    }

    /// `emit(E_BODY)`: a fragment of an outbound message.
    fn body(&mut self, flags: u32, bytes: &[u8]) -> Result<(), Fail> {
        let max = self.max;
        let fin = flags & MSG_FIN != 0;
        let text = flags & MSG_TEXT != 0;
        let (message, kind) = match &mut self.state {
            State::Dialling(dial) => (&mut dial.message, &mut dial.text),
            State::Open(open) => (&mut open.message, &mut open.text),
            State::Idle => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: a message before the upgrade request",
                ))
            }
            State::Answered(_) | State::Done => return Ok(()),
        };
        if message.is_empty() {
            *kind = text;
        }
        let size = message.len().saturating_add(bytes.len());
        if max > 0 && size > max {
            message.clear();
            return Err(Fail::failed_because(
                failed::F_LIMIT,
                "ws: the message is over the ceiling",
            ));
        }
        message.extend_from_slice(bytes);
        if !fin {
            return Ok(());
        }
        let whole = std::mem::take(message);
        let text = *kind;
        if let State::Dialling(dial) = &mut self.state {
            if dial.held.len() >= MAX_HELD_MESSAGES {
                return Err(Fail::failed_because(
                    failed::F_LIMIT,
                    "ws: too many messages held before the upgrade answered",
                ));
            }
            dial.held.push((text, whole));
            return Ok(());
        }
        self.send_message(text, whole).map_err(|e| *e)
    }

    /// Send a close frame (once) with `code` and `reason`, if the machine is open.
    fn close_frame(&mut self, code: CloseCode, reason: &str) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        if open.closing || open.failed.is_some() {
            return;
        }
        open.closing = true;
        open.message.clear();
        let frame = CloseFrame {
            code,
            reason: reason.to_owned().into(),
        };
        let _ = open.ws.close(Some(frame));
        let _ = open.ws.flush();
        self.drain_machine();
    }

    /// `emit(E_CLOSE)`: core ends the conn by its own decision. The answer is WRITE* only: the bytes already
    /// owed to the far end, then the close frame; nothing else is called on the session afterwards.
    fn farewell(&mut self, code: CloseCode) {
        let writes: VecDeque<Item> = std::mem::take(&mut self.queue)
            .into_iter()
            .filter(|item| matches!(item, Item::Write(_)))
            .collect();
        self.queued = writes.iter().map(Item::weight).sum();
        self.queue = writes;
        self.close_frame(code, "");
        if !matches!(self.state, State::Open(_)) {
            self.state = State::Done;
        }
    }

    /// The WAKE_AT time passed: read what the machine still holds, write what was queued.
    pub(crate) fn timer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        self.stock(h)?;
        self.pump();
        Ok(())
    }

    /// Write as many queued items as the answer takes. What does not fit stays queued, with the wake that writes
    /// it asked for in this same answer.
    pub(crate) fn flush(&mut self, now_ns: u64, out: &mut Out<'_>) -> Result<(), Fail> {
        // A queue that may not fit one answer asks for its wake first: the record is small, and a flush that
        // filled the buffer could not write it afterwards.
        let wake = self.more || (self.queue.len() > 1 && self.queued > FITS);
        if wake
            && out
                .put_pod(tag::WAKE_AT, &WakeAt { mono_ns: now_ns })
                .is_err()
        {
            return Ok(());
        }
        loop {
            while let Some(item) = self.queue.front() {
                if item.put(out).is_err() {
                    break;
                }
                let Some(mut sent) = self.queue.pop_front() else {
                    break;
                };
                self.queued = self.queued.saturating_sub(sent.weight());
                if let Item::Write(bytes) = &mut sent {
                    wipe(bytes);
                }
            }
            // Reading stopped at the high-water mark and the queue drained: read on while the answer has room.
            if self.queue.is_empty() && self.more {
                self.pump();
                if !self.queue.is_empty() {
                    continue;
                }
            }
            break;
        }
        let backed_up = !self.queue.is_empty() || self.more;
        if backed_up && !self.paused && out.put(tag::PAUSE, b"").is_ok() {
            self.paused = true;
        } else if !backed_up && self.paused && out.put(tag::RESUME, b"").is_ok() {
            self.paused = false;
        }
        if backed_up && !wake {
            // The buffer filled below the estimate, so the wake could not go before the items: it goes after
            // them if it fits.
            let _ = out.put_pod(tag::WAKE_AT, &WakeAt { mono_ns: now_ns });
        }
        Ok(())
    }

    /// `emit(E_CLOSE)`'s answer: the queued WRITEs, no other record; what does not fit is dropped (the conn is
    /// closing).
    pub(crate) fn flush_close(&mut self, out: &mut Out<'_>) {
        while let Some(mut item) = self.queue.pop_front() {
            if item.put(out).is_err() {
                break;
            }
            if let Item::Write(bytes) = &mut item {
                wipe(bytes);
            }
        }
        self.queue.clear();
        self.queued = 0;
    }

    /// The queued items (tests).
    #[cfg(test)]
    pub(crate) fn queue(&self) -> &VecDeque<Item> {
        &self.queue
    }

    /// Take the whole queue (tests drive the session without an answer buffer).
    #[cfg(test)]
    pub(crate) fn take(&mut self) -> Vec<Item> {
        self.queued = 0;
        self.queue.drain(..).collect()
    }
}

/// The nested head records of an answer: H_STATUS, then its lines as PAIR* (names lowercase).
fn head_records(answer: &handshake::Answer) -> Result<Vec<u8>, Fail> {
    use busbar_plugin_abi::records::Reply;
    let mut records = Reply::new();
    let full =
        |_: Full| Fail::failed_because(failed::F_LIMIT, "ws: the answer's head does not fit");
    records
        .put_pod(
            rec::H_STATUS,
            &U32Rec {
                value: u32::from(answer.status),
                _r: 0,
            },
        )
        .map_err(full)?;
    for (name, value) in &answer.headers {
        records.put_pair(rec::PAIR, name, value).map_err(full)?;
    }
    Ok(records.as_bytes().to_vec())
}

#[cfg(test)]
#[path = "tests/session_tests.rs"]
mod tests;
