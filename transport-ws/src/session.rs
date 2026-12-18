// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One WebSocket conn: the session `Transport::begin` returns (IF §8.7). It holds the protocol machine
//! (`tungstenite`'s context, sync, driven over one call's [`Wire`]) and a [`Queue`] of the records the next
//! answer owes core. Every method does its protocol work and queues [`Item`]s, and the caller (`crate::Ws`)
//! writes as many as the answer buffer takes with [`Session::flush`]; what does not fit stays queued, reading is
//! paused, and a WAKE_AT brings the `timer` call that writes the rest, so no answer ever exceeds core's
//! `max_out` and no side buffers without bound.
//!
//! The stream core sees is stream 1 (RFC 6455 carries one message stream per connection). Server role: the
//! conn was adopted from an upgrade, the 101 is `begin`'s first WRITE. Client role: `emit(E_HEAD)` on stream 0
//! opens stream 1 (STREAM_OPENED) and writes the request; the answer's head becomes STREAM_HEAD.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::http1::{self, BadFraming, Dechunk, ResponseHead};
use busbar_plugin_sdk::typed::transport::{close, msg, Head, HeadBuf, HeadWrite, Sink};
use busbar_plugin_sdk::typed::Full;
use tungstenite::error::ProtocolError;
use tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tungstenite::protocol::frame::Frame;
use tungstenite::protocol::{CloseFrame, MaskSource, Role, WebSocketConfig, WebSocketContext};
use tungstenite::{Bytes, Error as WsError, Message, Utf8Bytes};

use crate::handshake::{self, ACCEPT_TEXT_LEN, KEY_BYTES, SHA1_BYTES, SWITCHING_PROTOCOLS};
use crate::parts::{self, piece};
use crate::scan::TextScan;

/// The one stream a WebSocket conn carries.
const STREAM: u64 = 1;

/// How much the protocol machine reads from its wire at once, and the read buffer a session starts with
/// (4 KiB measured best: the library zero-fills this much before every read).
const READ_CHUNK: usize = 4 * 1024;

/// The most whole messages a dial holds while its handshake has not completed.
const MAX_HELD_MESSAGES: usize = 64;

/// Answer bytes queued for core (records, by [`Item::weight`]) before reading stops (a paused conn): bounds what
/// a slow `max_out` drain buffers, however small its messages.
const HIGH_WATER: usize = 1 << 20;

/// Capacity threshold above which drained unread buffers shrink.
const UNREAD_SHRINK_CAP: usize = 64 * 1024;

/// Capacity threshold above which an empty queue shrinks its slot allocation.
const QUEUE_ITEMS_SHRINK_CAP: usize = 256;

/// RFC 6455 section 5.5 control frame payload ceiling, independent of application message limits.
const MIN_CONTROL_FRAME_MAX: usize = 125;

/// The most bytes a record takes beyond the bytes it carries: an 8-byte head, at most 24 fixed bytes (WIRE_SEALED;
/// a record with a tail has at most 16), and padding to 8. Counted per item, so a queue of many small records is
/// measured as the answer bytes it needs.
const RECORD_OVERHEAD: usize = 32;

/// The largest single frame the protocol machine is asked to take, whatever the message ceiling: it reserves a
/// frame's whole declared length from its header alone, so a peer's 10-byte header must never ask for more than
/// this. A message over it still arrives in frames up to it.
const FRAME_MAX: usize = 1 << 30;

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
enum Item {
    /// Bytes for the far end that are not body bytes the engine gave (the 101, the upgrade request, frame
    /// headers, control frames): a WIRE_PART on the stream, control.
    Write(Vec<u8>),
    /// The payload of a message frame, masked or not: one byte for each body byte the engine gave. A
    /// WIRE_PART on the stream, payload.
    Payload(Vec<u8>),
    /// Bytes written after the stream's output ended (a reply to a late ping): the connection's own,
    /// stream 0, control.
    Conn(Vec<u8>),
    /// Owned staged frame buffer drained in `<= PIECE` chunks without re-copying:
    /// `bytes[cursor..payload_at]` is control (`WIRE_CONTROL`) and `bytes[payload_at..]` is
    /// payload (`WIRE_PAYLOAD`), or stream 0 `WIRE_CONTROL` when `ended` is true. Consumed bytes
    /// are wiped as `cursor` advances, and any remaining bytes are wiped on drop.
    Staged {
        bytes: Vec<u8>,
        cursor: usize,
        payload_at: usize,
        ended: bool,
    },
    /// The place of sealed value `slot` (`len` bytes) in the upgrade request: the engine writes it.
    Sealed { slot: u32, len: u32 },
    /// The stream's one end mark.
    WireEnd { how: u32, arg: u32 },
    /// A stream's head: nested head records.
    Head { end: bool, records: HeadBuf },
    /// A message fragment, flags as STREAM_BODY's: a view of the message's one buffer.
    Body { flags: u32, bytes: Bytes },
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
    /// How many wire records this item will emit from its current cursor.
    fn record_count(&self) -> usize {
        match self {
            Item::Staged {
                bytes,
                cursor,
                payload_at,
                ..
            } => {
                let ctrl = payload_at.saturating_sub(*cursor);
                let pay = bytes.len().saturating_sub((*cursor).max(*payload_at));
                ctrl.div_ceil(PIECE) + pay.div_ceil(PIECE)
            }
            _ => 1,
        }
    }

    /// The answer bytes this item's record(s) may take: its remaining bytes plus [`RECORD_OVERHEAD`]
    /// per record it will emit.
    fn weight(&self) -> usize {
        match self {
            Item::Staged { bytes, cursor, .. } => {
                bytes.len().saturating_sub(*cursor) + self.record_count() * RECORD_OVERHEAD
            }
            Item::Write(bytes) | Item::Payload(bytes) | Item::Conn(bytes) => {
                RECORD_OVERHEAD + bytes.len()
            }
            Item::Head { records, .. } => RECORD_OVERHEAD + records.len(),
            Item::Body { bytes, .. } => RECORD_OVERHEAD + bytes.len(),
            _ => RECORD_OVERHEAD,
        }
    }

    /// Write one record from this item. Returns `Ok(true)` when the item is completely drained,
    /// `Ok(false)` when further chunks remain in this item, or `Err(Full)` with nothing written.
    fn flush_step(&mut self, out: &mut impl Sink) -> Result<bool, Full> {
        match self {
            Item::Staged {
                bytes,
                cursor,
                payload_at,
                ended,
            } => {
                if *cursor >= bytes.len() {
                    return Ok(true);
                }
                let (end, stream, class) = if *cursor < *payload_at {
                    let end = (*cursor + PIECE).min(*payload_at);
                    let stream = if *ended { 0 } else { STREAM };
                    (end, stream, parts::WIRE_CONTROL)
                } else {
                    let end = (*cursor + PIECE).min(bytes.len());
                    if *ended {
                        (end, 0, parts::WIRE_CONTROL)
                    } else {
                        (end, STREAM, parts::WIRE_PAYLOAD)
                    }
                };
                out.part(stream, class, &bytes[*cursor..end])?;
                wipe_bytes(&mut bytes[*cursor..end]);
                *cursor = end;
                Ok(*cursor >= bytes.len())
            }
            other => {
                other.put(out)?;
                Ok(true)
            }
        }
    }

    /// Write this item as its record, or `Full` with nothing written.
    fn put(&self, out: &mut impl Sink) -> Result<(), Full> {
        match self {
            Item::Write(bytes) => out.part(STREAM, parts::WIRE_CONTROL, bytes),
            Item::Payload(bytes) => out.part(STREAM, parts::WIRE_PAYLOAD, bytes),
            Item::Conn(bytes) => out.part(0, parts::WIRE_CONTROL, bytes),
            Item::Staged { .. } => unreachable!("Item::Staged is flushed via flush_step"),
            Item::Sealed { slot, len } => out.sealed(STREAM, *slot, 0, *len),
            Item::WireEnd { how, arg } => out.end(STREAM, *how, *arg),
            Item::Head { end, records } => out.head(STREAM, *end, records),
            Item::Body { flags, bytes } => out.body(STREAM, *flags, bytes),
            Item::End => out.stream_end(STREAM),
            Item::Reset(code) => out.reset(STREAM, *code, 0),
            Item::Opened => out.opened(STREAM),
            Item::Close { abort } => out.close(if *abort {
                close::ABORT
            } else {
                close::GRACEFUL
            }),
        }
    }
}

impl Drop for Item {
    /// Bytes for the far end are zeroed however the item goes (written, abandoned at a close, or dropped with
    /// its session): a dialled head can carry credentials.
    fn drop(&mut self) {
        match self {
            Item::Write(bytes) | Item::Payload(bytes) | Item::Conn(bytes) => wipe(bytes),
            Item::Staged { bytes, cursor, .. } => {
                if *cursor < bytes.len() {
                    wipe_bytes(&mut bytes[*cursor..]);
                }
                bytes.clear();
            }
            _ => {}
        }
    }
}

/// Overwrite `buf` with zeros and empty it.
fn wipe(buf: &mut Vec<u8>) {
    wipe_bytes(buf);
    buf.clear();
}

/// Overwrite `buf` with zeros and release its heap allocation.
fn wipe_drop(buf: &mut Vec<u8>) {
    wipe(buf);
    *buf = Vec::new();
}

fn wipe_deque(buf: &mut VecDeque<u8>) {
    let (a, b) = buf.as_mut_slices();
    wipe_bytes(a);
    wipe_bytes(b);
    buf.clear();
}

fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// The total byte ceiling for messages held before the upgrade completes.
fn held_byte_limit(max: usize) -> usize {
    max.max(HIGH_WATER)
}

/// The records the next answers owe core, in order.
#[derive(Default)]
struct Queue {
    items: VecDeque<Item>,
    /// The answer bytes `items` weigh ([`Item::weight`]): what [`HIGH_WATER`] and [`FITS`] are measured against.
    bytes: usize,
    /// The stream's end mark is queued: no later record names the stream (rule L4).
    ended: bool,
}

impl Queue {
    fn push(&mut self, item: Item) {
        self.bytes += item.weight();
        self.items.push_back(item);
    }

    /// Leave the first record that does not fit, and everything after it, for the next answer.
    fn flush_into(&mut self, out: &mut impl Sink) {
        while let Some(front) = self.items.front_mut() {
            let before = front.weight();
            match front.flush_step(out) {
                Ok(true) => {
                    self.bytes -= before;
                    self.items.pop_front();
                }
                Ok(false) => {
                    let after = front.weight();
                    self.bytes -= before - after;
                }
                Err(Full) => break,
            }
        }
        if self.items.is_empty() && self.items.capacity() > QUEUE_ITEMS_SHRINK_CAP {
            self.items.shrink_to(QUEUE_ITEMS_SHRINK_CAP);
        }
    }

    /// Whether the queue holds more than one record to emit.
    fn has_multiple_records(&self) -> bool {
        self.items.len() > 1
            || self
                .items
                .front()
                .is_some_and(|item| item.record_count() > 1)
    }

    /// Queue `wire` for the far end as WRITE records no larger than [`PIECE`]: moved as it is when it is one
    /// piece, else cut into pieces and wiped.
    fn write(&mut self, mut wire: Vec<u8>) {
        if wire.len() > PIECE {
            self.copy_parts(&wire, false);
            wipe(&mut wire);
        } else if !wire.is_empty() {
            self.push_part(wire, false);
        }
    }

    /// Queue the control bytes and payload of a message as separate wire parts without copying the
    /// staged buffer.
    fn frame(&mut self, wire: Vec<u8>, payload_len: usize) {
        if payload_len == 0 {
            self.write(wire);
            return;
        }
        if wire.is_empty() {
            return;
        }
        let payload_at = wire.len() - payload_len;
        self.push(Item::Staged {
            bytes: wire,
            cursor: 0,
            payload_at,
            ended: self.ended,
        });
    }

    fn copy_parts(&mut self, bytes: &[u8], payload: bool) {
        for chunk in bytes.chunks(PIECE) {
            self.push_part(chunk.to_vec(), payload);
        }
    }

    fn push_part(&mut self, bytes: Vec<u8>, payload: bool) {
        let item = if self.ended {
            Item::Conn(bytes)
        } else if payload {
            Item::Payload(bytes)
        } else {
            Item::Write(bytes)
        };
        self.push(item);
    }

    /// Queue the stream's end mark, once: after it nothing queued names the stream.
    fn end(&mut self, how: u32) {
        if !self.ended {
            self.ended = true;
            self.push(Item::WireEnd { how, arg: 0 });
        }
    }

    /// Queue `bytes` for core as STREAM_BODY records no larger than [`PIECE`], each a view of the one buffer
    /// (an empty message is one empty fragment); `last` is added to the final record's `flags`.
    fn body(&mut self, flags: u32, last: u32, mut bytes: Bytes) {
        while bytes.len() > PIECE {
            self.push(Item::Body {
                flags,
                bytes: bytes.split_to(PIECE),
            });
        }
        self.push(Item::Body {
            flags: flags | last,
            bytes,
        });
    }

    /// The stream ends, cleanly or failed with `failed`, and the conn closes (`abort`: with no closing
    /// handshake). An output not yet ended ends failed here, ahead of the close: the session is over.
    fn finish(&mut self, failed: Option<CloseCode>, abort: bool) {
        self.end(parts::END_FAILED);
        self.push(match failed {
            Some(code) => Item::Reset(u32::from(u16::from(code))),
            None => Item::End,
        });
        self.push(Item::Close { abort });
    }
}

/// The conn as the protocol machine sees it for one call: the bytes it may read (none left reads as "would
/// block", or as the end once the carrier ended) and where its frames for the far end go. Nothing is copied
/// in to be read: the machine reads the caller's bytes where they are.
struct Wire<'a> {
    unread: &'a [u8],
    ended: bool,
    out: &'a mut Vec<u8>,
}

impl<'a> Wire<'a> {
    /// The wire of a call that only writes.
    fn writer(out: &'a mut Vec<u8>) -> Self {
        Wire {
            unread: &[],
            ended: false,
            out,
        }
    }
}

impl Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.unread.is_empty() && !self.ended {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.unread.len());
        let (now, rest) = self.unread.split_at(n);
        buf[..n].copy_from_slice(now);
        self.unread = rest;
        Ok(n)
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Mask bytes a dialled session may hold: [`Session::stock`] tops the stock up to this from the host, and a
/// frame takes four.
const MASK_STOCK: usize = 4096;

/// The stock level in bytes under which the next call tops it up: 2048 bytes (512 frame masks at 4 bytes
/// per mask). Long messages also replenish the stock between continuation frames.
const MASK_LOW: usize = 2048;

/// The mask bytes a read is started with at least: a pong (or the echo of a close) it may send, the flush
/// after the reads, and this side's own close frame, with room to spare.
const MASK_READ_RESERVE: usize = 64;

#[derive(Default)]
struct MaskStock {
    bytes: Vec<u8>,
    at: usize,
}

/// The frame masks a dialled end's protocol machine draws (RFC 6455 section 5.3): the host's random bytes, drawn
/// at the start of each call that holds the host (the tungstenite fork's `MaskSource`), so no frame is masked by a
/// crate's own generator and the library links no `rand`. Shared between the session, which fills it, and the
/// machine, which takes four bytes per client frame; it fails the send when it runs dry, never a short or
/// repeated mask.
#[derive(Clone, Default)]
struct Masks(Arc<Mutex<MaskStock>>);

impl Masks {
    fn lock(&self) -> std::sync::MutexGuard<'_, MaskStock> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Fewer mask bytes are left than the frames one more read and the close after it may send.
    fn low(&self) -> bool {
        let stock = self.lock();
        stock.bytes.len() - stock.at < MASK_READ_RESERVE
    }
}

impl MaskSource for Masks {
    fn fill(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut stock = self.lock();
        let Some(masks) = stock.bytes[stock.at..].get(..buf.len()) else {
            return Err(std::io::Error::other("ws: the mask stock ran out"));
        };
        buf.copy_from_slice(masks);
        stock.at += buf.len();
        Ok(())
    }
}

/// The test harness's seed (`test-seeded`; never on in a shipped build, where the handshake key and every
/// frame's mask stay random as RFC 6455 section 5.3 requires): a seeded dial's key is fixed and its frames
/// carry the all-zero mask, so the bytes a scripted dial writes are the same every run. A session is seeded
/// only when `Session::dialled` is built with the feature (or a unit test asks for it).
mod seeded {
    /// The handshake key a seeded dial sends (RFC 6455 section 1.3's own example).
    pub(super) const KEY: &[u8; crate::handshake::KEY_TEXT_LEN] = b"dGhlIHNhbXBsZSBub25jZQ==";
}

/// The protocol machine's configuration under the message ceiling `max` (`0` = none: the library's defaults).
fn config_for(max: usize) -> WebSocketConfig {
    let config = WebSocketConfig::default().read_buffer_size(READ_CHUNK);
    if max > 0 {
        config
            .max_message_size(Some(max))
            .max_frame_size(Some(max.clamp(MIN_CONTROL_FRAME_MAX, FRAME_MAX)))
    } else {
        config
    }
}

/// The RFC 6455 close code an `E_CLOSE` reason puts on the wire (IF §8.7 round 16).
fn close_code_for(reason: u32) -> CloseCode {
    match reason {
        close::NORMAL => CloseCode::Normal,
        close::DRAIN => CloseCode::Restart,
        close::REVOKED => CloseCode::Policy,
        close::TIMEOUT => CloseCode::Again,
        _ => CloseCode::Error,
    }
}

/// The close code an `E_REFUSE` neutral status maps to (IF §8.7: 4xx 1008, 5xx 1011).
fn close_code_of_status(status: u32) -> CloseCode {
    match status {
        400..=499 => CloseCode::Policy,
        _ => CloseCode::Error,
    }
}

/// The close code an `E_RESET` code puts on the wire: a stall cut asks the peer to retry later, a code the
/// protocol allows goes as given, anything else is a server error.
fn close_code_of_reset(code: u32) -> CloseCode {
    if code == piece::RESET_STALLED {
        return CloseCode::Again;
    }
    match u16::try_from(code).map(CloseCode::from) {
        Ok(c) if (1000..=4999).contains(&u16::from(c)) && c.is_allowed() => c,
        _ => CloseCode::Error,
    }
}

/// The close code a read failure ends the inbound frames with (RFC 6455 section 7.4.1): `Abnormal` (1006, never
/// sent) when the connection itself is gone and there is no one to tell.
fn failure_code(e: &WsError) -> CloseCode {
    match e {
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => CloseCode::Abnormal,
        WsError::Protocol(_) => CloseCode::Protocol,
        WsError::Utf8(_) => CloseCode::Invalid,
        WsError::Capacity(_) => CloseCode::Size,
        _ => CloseCode::Abnormal,
    }
}

/// `text` cut to at most [`REASON_MAX`] bytes at a character boundary.
fn cut(text: &[u8]) -> Utf8Bytes {
    // A scalar starting before the cutoff may need three more bytes to decode.
    let text = String::from_utf8_lossy(&text[..text.len().min(REASON_MAX + 3)]);
    text[..text.floor_char_boundary(REASON_MAX)].into()
}

/// The open protocol machine and what rides it.
struct Open {
    ws: Box<WebSocketContext>,
    /// The inbound bytes' text, judged at the first invalid byte ([`TextScan`]).
    scan: TextScan,
    /// Bytes ingested and not read yet: reading stopped at the high-water mark, with a read cursor.
    unread: Vec<u8>,
    unread_pos: usize,
    /// The carrier ended behind the bytes ingested so far.
    ended: bool,
    /// The pieces of an outbound message not yet marked complete, its kind, and whether one is active.
    message: Vec<u8>,
    text: bool,
    in_message: bool,
    /// The failure that ended the inbound frames (its close code), if the far end broke the protocol or the
    /// carrier ended with no closing handshake (`1006`).
    failed: Option<CloseCode>,
    /// The inbound frames ended: the stream is over for core.
    over: bool,
    /// A close frame of this side's went out.
    closing: bool,
}

impl Open {
    /// The machine of one end of an open conn under the message ceiling `max`, its inbound text judged by `scan`.
    fn new(role: Role, scan: TextScan, max: usize) -> Self {
        Open {
            ws: Box::new(WebSocketContext::new(role, Some(config_for(max)))),
            scan,
            unread: Vec::new(),
            unread_pos: 0,
            ended: false,
            message: Vec::new(),
            text: false,
            in_message: false,
            failed: None,
            over: false,
            closing: false,
        }
    }

    /// This side's close frame, sent once: the bytes it puts on the wire (none when one already went out, or the
    /// machine has no one left to tell).
    fn close(&mut self, code: CloseCode, reason: Utf8Bytes) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.closing {
            self.closing = true;
            let frame = CloseFrame { code, reason };
            let _ = self.ws.close(&mut Wire::writer(&mut out), Some(frame));
        }
        out
    }
}

impl Drop for Open {
    /// Wipe what was held unread or unsent, however the session ends.
    fn drop(&mut self) {
        wipe(&mut self.unread);
        wipe(&mut self.message);
    }
}

/// A complete message. Validate text once, before staging or splitting it across frames.
struct Outbound {
    kind: Data,
    bytes: Vec<u8>,
}

impl Outbound {
    fn new(text: bool, bytes: Vec<u8>) -> Result<Self, Fail> {
        let kind = if text { Data::Text } else { Data::Binary };
        let message = Self { kind, bytes };
        if text && std::str::from_utf8(&message.bytes).is_err() {
            return Err(not_utf8());
        }
        Ok(message)
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        // A successful send takes the buffer. Wipe any rejected or abandoned message.
        wipe(&mut self.bytes);
    }
}

/// A dialled conn whose upgrade request went out and whose answer is not whole.
struct Dial {
    /// The `sec-websocket-accept` the 101 must carry, and the subprotocols the request offered.
    expected: [u8; ACCEPT_TEXT_LEN],
    offered: Vec<Vec<u8>>,
    /// Every byte read since the request: the answer's head, then what follows it.
    seen: Vec<u8>,
    /// The first unchecked start position for the head's four-byte terminator.
    search_from: usize,
    ended: bool,
    /// Whole messages written before the 101, and their total payload bytes.
    held: Vec<Outbound>,
    held_bytes: usize,
    message: Vec<u8>,
    text: bool,
    in_message: bool,
    /// The close frame an END, REFUSE or RESET asked for before the 101: the output has ended, so later
    /// messages are dropped, and the frame goes out as soon as the 101 opens the machine.
    closed: Option<(CloseCode, Utf8Bytes)>,
}

impl Drop for Dial {
    /// Wipe handshake bytes and unsent messages, however the session ends.
    fn drop(&mut self) {
        wipe(&mut self.seen);
        wipe(&mut self.message);
    }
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

impl Drop for Answered {
    fn drop(&mut self) {
        wipe_deque(&mut self.inbound);
    }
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

/// One WebSocket conn: what `Transport::begin` returns.
pub struct Session {
    state: State,
    max: usize,
    queue: Queue,
    /// Body bytes the engine gave for the stream, and payload bytes queued for the wire: equal at a
    /// successful end (rule L6). A fragment of a message the engine never finished is given, not written.
    given: u64,
    payload_out: u64,
    /// Core ended output and owns the remaining close decision.
    close_deferred: bool,
    /// Reading stopped at the high-water mark: more may be held unread, and the next pump reads it.
    more: bool,
    /// The masks a dialled end's frames carry; `None` on an accepted end, whose frames go unmasked.
    masks: Option<Masks>,
    /// A dialled session under the test seed (`seeded`): its key is fixed and its masks are all zero. Set
    /// only by a `test-seeded` build's `Session::dialled` (or a unit test); `false` in every shipped build.
    seeded: bool,
    /// Bytes of the current `ingest` call's input the session will never frame (they follow a close frame or a
    /// failure, or reach a session that reads nothing): not taken. Reset by each `ingest`.
    unframed: usize,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("queued", &self.queue.items.len())
            .finish_non_exhaustive()
    }
}

/// What a session needs of the host: the handshake's SHA-1 and its random key. A host crypto error is `?`ed, so
/// it reaches core as a Fail (IF §15.4 rule (f)); tests supply a fixed answer.
pub(crate) trait Crypto {
    /// SHA-1 of `data` (RFC 6455 section 4.2.2's accept).
    fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail>;
    /// The 16 random bytes of a fresh handshake key.
    fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail>;
    /// Fill `buf` with random bytes (a client frame's masks, RFC 6455 section 5.3).
    fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail>;
}

impl<H: HostExt> Crypto for H {
    fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail> {
        let mut digest = Digest::empty();
        self.digest_into(Hash::Sha1, data, &mut digest)?;
        digest.as_slice().try_into().map_err(|_| {
            Fail::failed_because(failed::F_UNAVAILABLE, "ws: invalid SHA-1 digest length")
        })
    }
    fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail> {
        Ok(self.random::<KEY_BYTES>()?)
    }
    fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail> {
        Ok(self.random_into(buf)?)
    }
}

fn protocol(text: &'static str) -> Fail {
    Fail::failed_because(failed::F_PROTOCOL, text)
}

/// An outbound text message that is not UTF-8 (RFC 6455 section 5.6).
fn not_utf8() -> Fail {
    Fail::refused_because(refused::R_INVALID, "ws: a text message is not UTF-8")
}

impl Session {
    fn new(state: State, max: usize, masks: Option<Masks>) -> Self {
        Session {
            state,
            max,
            queue: Queue::default(),
            given: 0,
            payload_out: 0,
            close_deferred: false,
            more: false,
            masks,
            seeded: false,
            unframed: 0,
        }
    }

    /// The session of an accepted upgrade (`ConnInfo::head`, `leftover`): judge the opening, queue the 101,
    /// then read what rode in behind the head as the first frames.
    pub(crate) fn accept(
        h: &impl Crypto,
        head: Head<'_>,
        leftover: &[u8],
        max: usize,
    ) -> Result<Session, Fail> {
        let upgrade = handshake::read_upgrade(head)?;
        let digest = h.sha1(&handshake::accept_input(upgrade.key))?;
        let wire = handshake::response(&handshake::accept_value(&digest), &upgrade.respond);
        let open = Open::new(Role::Server, TextScan::masked(), max);
        let mut session = Session::new(State::Open(open), max, None);
        session.queue.write(wire);
        if !leftover.is_empty() {
            session.ingest(h, leftover)?;
        }
        Ok(session)
    }

    /// The session of a dialled conn: nothing goes out until `emit(E_HEAD)`.
    pub(crate) fn dialled(max: usize) -> Session {
        Session::dialled_with(max, cfg!(feature = "test-seeded"))
    }

    /// A dialled session with the test seed on or off. Shipped builds reach it only through
    /// [`Session::dialled`] (seed off); unit tests drive both the seeded and the host-drawn paths whatever
    /// features the workspace unifies onto them.
    fn dialled_with(max: usize, seeded: bool) -> Session {
        let mut session = Session::new(State::Idle, max, Some(Masks::default()));
        session.seeded = seeded;
        session
    }

    /// Top the dialled end's mask stock up from the host when it runs low: every call that can write a frame
    /// holds the host, so the machine never reaches for a generator of its own. An accepted end sends unmasked
    /// frames and draws nothing. A seeded session (`test-seeded`) stocks the all-zero mask instead, so a scripted
    /// dial writes the same bytes every run.
    fn stock(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        let Some(masks) = &self.masks else {
            return Ok(());
        };
        let mut stock = masks.lock();
        let start = stock.at;
        let remaining = stock.bytes.len() - start;
        if remaining >= MASK_LOW {
            return Ok(());
        }
        stock.bytes.copy_within(start.., 0);
        stock.at = 0;
        stock.bytes.resize(MASK_STOCK, 0);
        let fresh = &mut stock.bytes[remaining..];
        if self.seeded {
            fresh.fill(0);
        } else if let Err(fail) = h.mask_bytes(fresh) {
            wipe_bytes(fresh);
            stock.bytes.truncate(remaining);
            return Err(fail);
        }
        Ok(())
    }

    /// Bytes read from the conn (empty = the carrier's end). Returns how many of `bytes` the session took: all
    /// of them but the ones it will never frame (those behind a close frame or a failure, behind a finished
    /// answer, or at a session that reads nothing), which core is left holding and closes on (row 18).
    pub(crate) fn ingest(&mut self, h: &impl Crypto, bytes: &[u8]) -> Result<usize, Fail> {
        self.stock(h)?;
        self.unframed = 0;
        match &mut self.state {
            State::Open(open) => {
                if bytes.is_empty() {
                    open.ended = true;
                } else {
                    open.scan.feed(bytes);
                    self.unframed = open.scan.unjudged();
                }
                self.pump(bytes);
            }
            State::Dialling(dial) => {
                dial.seen.extend_from_slice(bytes);
                dial.ended |= bytes.is_empty();
                self.answer(h)?;
            }
            State::Answered(answered) => {
                let over = self.more
                    && self.queue.bytes >= HIGH_WATER
                    && !bytes.is_empty()
                    && answered.inbound.len().saturating_add(bytes.len()) > HIGH_WATER;
                if over {
                    self.more = false;
                    self.unframed = bytes.len();
                    wipe_deque(&mut answered.inbound);
                    self.state = State::Done;
                    self.queue.finish(Some(CloseCode::Policy), true);
                    return Ok(0);
                }
                answered.inbound.extend(bytes);
                answered.ended |= bytes.is_empty();
                self.answered_body();
            }
            State::Idle | State::Done => self.unframed = bytes.len(),
        }
        Ok(bytes.len() - self.unframed.min(bytes.len()))
    }

    /// Hand the machine `bytes` (behind what an earlier call left unread) and read every whole message it then
    /// holds, until the queue is over its high-water mark: each is queued as fragments where the machine put it,
    /// what the machine owes the far end is queued behind them, and the end of the frames is settled.
    fn pump(&mut self, bytes: &[u8]) {
        let unread_cap = if self.max == 0 {
            64 << 20
        } else {
            self.max.max(HIGH_WATER).saturating_add(16)
        };
        let State::Open(open) = &mut self.state else {
            return;
        };
        self.more = false;
        if open.over {
            self.unframed = self.unframed.max(bytes.len());
            return;
        }
        let feed = if bytes.is_empty() {
            bytes
        } else if open.scan.protocol_error {
            &bytes[..open.scan.feed_limit()]
        } else {
            bytes
        };
        let mut held = std::mem::take(&mut open.unread);
        let mut held_pos = std::mem::take(&mut open.unread_pos);
        if held_pos >= held.len() {
            wipe(&mut held);
            if held.capacity() > UNREAD_SHRINK_CAP {
                held.shrink_to(UNREAD_SHRINK_CAP);
            }
            held_pos = 0;
        }
        if held_pos < held.len() && !feed.is_empty() {
            if held_pos >= held.len() / 2 {
                let rem = held.len() - held_pos;
                held.copy_within(held_pos.., 0);
                wipe_bytes(&mut held[rem..]);
                held.truncate(rem);
                held_pos = 0;
            }
            held.extend_from_slice(feed);
        }
        let unread = if held_pos >= held.len() {
            feed
        } else {
            &held[held_pos..]
        };
        let unread_len = unread.len();
        let mut out = Vec::new();
        let mut wire = Wire {
            unread,
            ended: open.ended,
            out: &mut out,
        };
        let mut ended = false;
        loop {
            // Reading also stops while the mask stock is near dry: a read answers a ping with a masked pong, and
            // only a call that holds the host can top the stock up (the next `timer` or `ingest`).
            if self.queue.bytes + wire.out.len() >= HIGH_WATER
                || self.masks.as_ref().is_some_and(Masks::low)
            {
                self.more = true;
                break;
            }
            match open.ws.read(&mut wire) {
                Ok(Message::Binary(data)) => self.queue.body(msg::BINARY, msg::FIN, data),
                Ok(Message::Text(text)) => self.queue.body(msg::TEXT, msg::FIN, text.into()),
                Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                Ok(Message::Close(_)) => {
                    if open.scan.bad_close {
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
                Err(e) => {
                    open.failed = Some(failure_code(&e));
                    break;
                }
            }
        }
        // The scan judged every byte ingested, read or not: while reading is stopped at the mark, the messages
        // ahead of a bad byte are still owed to core, so the verdict waits for the pump that reads up to it.
        if !self.more && matches!(open.failed, None | Some(CloseCode::Abnormal)) {
            if open.scan.protocol_error {
                open.failed = Some(CloseCode::Protocol);
            } else if open.scan.bad {
                open.failed = Some(CloseCode::Invalid);
            }
        }
        ended |= open.failed.is_some();
        // What the machine owes the far end (a pong, the echo of a close) goes out now; a flush that finds the
        // connection gone has no one to tell.
        let _ = open.ws.flush(&mut wire);
        let unjudged_after_feed = bytes.len() - feed.len();
        let unjudged_in_feed = self.unframed.saturating_sub(unjudged_after_feed);
        let tail_unframed =
            unjudged_after_feed + unjudged_in_feed.max(wire.unread.len().min(feed.len()));
        if ended {
            // The machine read its last frame: what it left unread is never framed.
            self.unframed = tail_unframed.min(bytes.len());
        }
        // When `!ended` (paused at high-water), keep `self.unframed` from `open.scan.unjudged()` intact
        // so trailing bytes behind a bad byte or close frame remain untaken.
        self.more &= !ended;
        let remaining = wire.unread.len();
        let consumed = unread_len - remaining;
        if self.more && remaining > unread_cap {
            // Unread backlog past the connection ceiling even after pausing: fail closed and drop,
            // preserving any 1002/1007 verdict already diagnosed in the scan.
            open.failed = Some(if open.scan.protocol_error {
                CloseCode::Protocol
            } else if open.scan.bad {
                CloseCode::Invalid
            } else {
                CloseCode::Policy
            });
            ended = true;
            self.more = false;
            self.unframed = tail_unframed.min(bytes.len());
            wipe(&mut held);
            if held.capacity() > UNREAD_SHRINK_CAP {
                held.shrink_to(UNREAD_SHRINK_CAP);
            }
            open.unread = held;
            open.unread_pos = 0;
        } else if self.more && remaining > 0 {
            if held_pos >= held.len() {
                open.unread = wire.unread.to_vec();
                open.unread_pos = 0;
            } else {
                wipe_bytes(&mut held[held_pos..held_pos + consumed]);
                held_pos += consumed;
                if held_pos > 0 && held_pos >= held.len() / 2 {
                    held.copy_within(held_pos.., 0);
                    wipe_bytes(&mut held[remaining..]);
                    held.truncate(remaining);
                    held_pos = 0;
                }
                open.unread = held;
                open.unread_pos = held_pos;
            }
        } else {
            wipe(&mut held);
            if held.capacity() > UNREAD_SHRINK_CAP {
                held.shrink_to(UNREAD_SHRINK_CAP);
            }
            open.unread = held;
            open.unread_pos = 0;
        }
        self.queue.write(out);
        if ended {
            self.finish_inbound();
        }
    }

    /// The inbound frames are over: answer a failure with its close frame, end the stream (clean or failed) and
    /// close the conn.
    fn finish_inbound(&mut self) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        open.over = true;
        let failed = open.failed;
        if let Some(code) = failed.filter(|code| *code != CloseCode::Abnormal) {
            let wire = open.close(code, Utf8Bytes::default());
            self.queue.write(wire);
        }
        self.queue
            .finish(failed, failed == Some(CloseCode::Abnormal));
    }

    /// A dialled conn's answer: once its head is whole, either the 101 (open the session, release the held
    /// messages, read what follows as frames) or a refusal (hand the head and body up).
    fn answer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        let State::Dialling(dial) = &mut self.state else {
            return Ok(());
        };
        // Informational heads before the final answer are skipped here and dropped once, not one by one.
        let mut skip = 0;
        let answer = loop {
            let answer = match http1::read_response_head(&dial.seen[skip..], dial.search_from) {
                Ok(Some(answer)) => answer,
                Ok(None) if dial.ended => {
                    return Err(protocol(
                        "ws: the connection ended before the upgrade answered",
                    ))
                }
                Ok(None) => {
                    dial.seen.drain(..skip);
                    dial.search_from = dial.seen.len().saturating_sub(http1::HEAD_END.len() - 1);
                    return Ok(());
                }
                Err(why) => return Err(protocol(why)),
            };
            if !(100..200).contains(&answer.status) || answer.status == SWITCHING_PROTOCOLS {
                break answer;
            }
            // An informational head before the final answer: dropped, the final one follows.
            skip += answer.head_len;
            dial.search_from = 0;
        };
        dial.seen.drain(..skip);
        let State::Dialling(mut dial) = std::mem::replace(&mut self.state, State::Done) else {
            return Ok(());
        };
        if answer.status == SWITCHING_PROTOCOLS {
            let switched = self.switch(h, &answer, &mut dial);
            wipe(&mut dial.seen);
            return switched;
        }
        let rest = dial.seen.split_off(answer.head_len);
        let rest_len = rest.len();
        wipe(&mut dial.seen);
        // Not an upgrade: the answer is the stream's head and body, as the framer's `Answered` phase handed up.
        let bodiless = matches!(answer.status, 204 | 304);
        // A transfer coding this transport cannot decode leaves the body's end unknowable, as a bad length does:
        // the head still goes up, and the stream ends failed.
        let chunked = if bodiless {
            Ok(false)
        } else {
            http1::chunked(&answer)
        };
        let declared = match chunked {
            _ if bodiless => Ok(Some(0)),
            Ok(true) => Ok(None),
            Ok(false) => http1::content_length(&answer),
            Err(BadFraming) => Err(BadFraming),
        };
        let chunked = (chunked == Ok(true)).then(Box::<Dechunk>::default);
        let records = head_records(&answer)?;
        match declared {
            Ok(left) => {
                self.queue.push(Item::Head {
                    end: left == Some(0),
                    records,
                });
                self.state = State::Answered(Answered {
                    inbound: rest.into(),
                    ended: dial.ended,
                    left,
                    chunked,
                });
                self.answered_body();
            }
            Err(BadFraming) => {
                self.queue.push(Item::Head { end: true, records });
                self.unframed = rest_len;
                self.queue.finish(Some(CloseCode::Protocol), true);
            }
        }
        Ok(())
    }

    /// Adopt the upgraded client connection and borrow any frames that arrived behind the 101.
    fn switch(
        &mut self,
        h: &impl Crypto,
        answer: &ResponseHead,
        dial: &mut Dial,
    ) -> Result<(), Fail> {
        handshake::check_switch(answer, &dial.expected, &dial.offered).map_err(protocol)?;
        self.queue.push(Item::Head {
            end: false,
            records: head_records(answer)?,
        });
        let rest = &dial.seen[answer.head_len..];
        let mut open = Open::new(Role::Client, TextScan::default(), self.max);
        // A message whose first fragments came before the 101 goes on where they left it.
        open.message = std::mem::take(&mut dial.message);
        open.text = dial.text;
        open.in_message = dial.in_message;
        if let Some(masks) = &self.masks {
            open.ws.set_mask_source(masks.clone());
        }
        open.scan.feed(rest);
        self.unframed = open.scan.unjudged();
        open.ended = dial.ended;
        self.state = State::Open(open);
        if let Some((code, reason)) = dial.closed.take() {
            // The output ended before the 101 (nothing it held survived that): the close frame it asked for is
            // this side's first frame.
            self.close_frame(code, reason);
        } else {
            for message in dial.held.drain(..) {
                self.send_message(h, message, FRAME_MAX)?;
            }
        }
        self.pump(rest);
        Ok(())
    }

    /// Hand up an answered refusal's body as it arrives, and end the stream at its end.
    fn answered_body(&mut self) {
        let State::Answered(a) = &mut self.state else {
            return;
        };
        if a.left == Some(0) && a.chunked.is_none() {
            let dropped = a.inbound.len();
            wipe_deque(&mut a.inbound);
            self.more = false;
            // Bytes behind the answer's end are never framed.
            self.unframed = dropped;
            self.state = State::Done;
            self.queue.finish(None, false);
            return;
        }
        if self.queue.bytes >= HIGH_WATER {
            self.more = true;
            return;
        }
        let mut body = Vec::new();
        let room = HIGH_WATER.saturating_sub(self.queue.bytes);
        // `Some(whole)` once the body ended: at its declared end, or short of it.
        let finished = if let Some(decoder) = a.chunked.as_mut() {
            let mut chunk_buf = VecDeque::new();
            let mut fed = None;
            loop {
                if !a.inbound.is_empty() && body.len() < room {
                    let take = (room - body.len()).clamp(64, PIECE).min(a.inbound.len());
                    chunk_buf.extend(a.inbound.drain(..take));
                }
                match decoder.feed(&mut chunk_buf, &mut body) {
                    Some(whole) => {
                        fed = Some(whole);
                        break;
                    }
                    None if a.inbound.is_empty() => {
                        if a.ended && chunk_buf.is_empty() {
                            fed = Some(false);
                        }
                        break;
                    }
                    None if body.len() >= room => break,
                    None => {}
                }
            }
            for b in chunk_buf.iter().rev().copied() {
                a.inbound.push_front(b);
            }
            wipe_deque(&mut chunk_buf);
            fed
        } else {
            let avail = a.inbound.len();
            let take = a
                .left
                .map_or(avail, |l| {
                    usize::try_from(l).map_or(avail, |l| l.min(avail))
                })
                .min(room);
            body.extend(a.inbound.drain(..take));
            a.left = a.left.map(|l| l - take as u64);
            if a.left == Some(0) {
                Some(true)
            } else if a.ended && a.inbound.is_empty() {
                Some(a.left.is_none())
            } else {
                None
            }
        };
        if !body.is_empty() {
            self.queue.body(0, 0, body.into());
        }
        if let Some(whole) = finished {
            self.more = false;
            // Bytes behind the answer's end are never framed.
            self.unframed = a.inbound.len();
            wipe_deque(&mut a.inbound);
            self.state = State::Done;
            self.queue
                .finish((!whole).then_some(CloseCode::Protocol), !whole);
        } else {
            self.more = !a.inbound.is_empty() && self.queue.bytes >= HIGH_WATER;
        }
    }

    /// Fragment only after validating the complete message. Each client frame needs a fresh mask.
    fn send_message(
        &mut self,
        h: &impl Crypto,
        mut message: Outbound,
        frame_max: usize,
    ) -> Result<(), Fail> {
        debug_assert!(frame_max > 0);
        let mut bytes = Bytes::from(std::mem::take(&mut message.bytes));
        let mut kind = message.kind;
        loop {
            // Even an empty message has one final data frame. A UTF-8 scalar may span frames.
            let payload_len = bytes.len().min(frame_max);
            let payload = bytes.split_to(payload_len);
            let fin = bytes.is_empty();
            let frame = Frame::message(payload, OpCode::Data(kind), fin);
            self.send_frame(frame)?;
            if fin {
                return Ok(());
            }
            self.stock(h)?;
            kind = Data::Continue;
        }
    }

    /// Flush each frame separately so its header and payload retain distinct wire accounting.
    fn send_frame(&mut self, frame: Frame) -> Result<(), Fail> {
        let State::Open(open) = &mut self.state else {
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "ws: the connection is not open",
            ));
        };
        let payload_len = frame.payload().len();
        let mut out = Vec::new();
        let mut wire = Wire::writer(&mut out);
        let sent = open
            .ws
            .write(&mut wire, Message::Frame(frame))
            .and_then(|()| open.ws.flush(&mut wire));
        if sent.is_ok() && out.len() >= payload_len + 2 {
            self.queue.frame(out, payload_len);
            self.payload_out = self.payload_out.saturating_add(payload_len as u64);
        } else {
            self.queue.write(out);
        }
        sent.map_err(|e| match e {
            WsError::Capacity(_) => {
                Fail::failed_because(failed::F_LIMIT, "ws: the message is over the ceiling")
            }
            WsError::Utf8(_) => not_utf8(),
            _ => Fail::failed_because(failed::F_UNAVAILABLE, "ws: the connection is closed"),
        })
    }

    /// The engine sends pieces (a WebSocket conn has the one stream, so its number states nothing): a set
    /// in the fixed order HEAD, BODY, TRAILERS, END with one entry of `blobs` per piece that carries bytes;
    /// or RESET, REFUSE (one blob: the text) or CLOSE alone. `arg`: BODY's message flags when BODY is
    /// present, else the lone piece's argument.
    ///
    /// An ordinary terminal writes its close frame ahead of the end mark. END and ordinary REFUSE can
    /// claim END_FLUSH only when all given payload is framed and no fragment is pending. With E_DEFER_CLOSE
    /// the mark follows the framed output and core chooses the close frame later. A reset or deferred refusal
    /// ends failed. A stall reset (piece::RESET_STALLED, whose code has bit 31 set) is never deferred.
    pub(crate) fn emit(
        &mut self,
        h: &impl Crypto,
        pieces: u32,
        arg: u32,
        blobs: &[&[u8]],
    ) -> Result<(), Fail> {
        if self.close_deferred && pieces != piece::CLOSE {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "ws: stream output has ended",
            ));
        }
        // A refusal states a neutral 4xx or 5xx status (the low 16 bits); any other is refused (IF §8.7).
        if pieces == piece::REFUSE && !(400..=599).contains(&(arg & 0xFFFF)) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "ws: a refusal's status is not 4xx or 5xx",
            ));
        }
        self.stock(h)?;
        // piece::RESET_STALLED (0xFFFF_0001) carries bit 31 as part of its code: core's stall cut is always an
        // ordinary reset that closes 1013 at once, never a deferred one.
        let defer = arg & parts::E_DEFER_CLOSE != 0
            && !(pieces == piece::RESET && arg == piece::RESET_STALLED);
        if pieces & piece::TOGETHER != 0 && pieces & !piece::TOGETHER == 0 {
            let mut blobs = blobs.iter().copied();
            let head = (pieces & piece::HEAD != 0).then(|| blobs.next().unwrap_or_default());
            let body = (pieces & piece::BODY != 0).then(|| blobs.next().unwrap_or_default());
            // On an accepted connection the 101 already went out, so only the body matters.
            if let Some(head) = head.filter(|_| self.masks.is_some()) {
                self.open_request(h, head, body.map(|bytes| (arg, bytes)))?;
            } else if let Some(bytes) = body {
                // A message after the output ended (or the inbound frames did) is dropped, not given.
                let count_given = match &self.state {
                    State::Open(open) => !(open.over || open.closing),
                    State::Dialling(dial) => dial.closed.is_none(),
                    State::Idle => true,
                    State::Answered(_) | State::Done => false,
                };
                self.body(h, arg, bytes)?;
                if count_given {
                    self.given = self.given.saturating_add(bytes.len() as u64);
                }
            }
            if pieces & piece::END != 0 {
                let how = self.output_end();
                if defer {
                    self.defer_close(how);
                } else {
                    self.close_frame(CloseCode::Normal, Utf8Bytes::default());
                    self.queue.end(how);
                }
            }
            return Ok(());
        }
        match pieces {
            piece::RESET | piece::REFUSE if defer => self.defer_close(parts::END_FAILED),
            piece::RESET => {
                self.close_frame(close_code_of_reset(arg), Utf8Bytes::default());
                self.queue.end(parts::END_FAILED);
            }
            // The neutral status is the low 16 bits; the flags above it state nothing a close frame carries.
            piece::REFUSE => {
                let how = self.output_end();
                self.close_frame(
                    close_code_of_status(arg & 0xFFFF),
                    cut(blobs.first().copied().unwrap_or_default()),
                );
                self.queue.end(how);
            }
            piece::CLOSE => self.farewell(close_code_for(arg)),
            _ => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: an emit piece this transport does not know",
                ))
            }
        }
        Ok(())
    }

    /// The end mark for END or ordinary REFUSE, checked before closing can discard unframed payload.
    fn output_end(&self) -> u32 {
        if matches!(&self.state, State::Open(open) if !open.in_message)
            && self.payload_out == self.given
        {
            parts::END_FLUSH
        } else {
            parts::END_FAILED
        }
    }

    fn defer_close(&mut self, how: u32) {
        self.drop_unsent();
        self.close_deferred = true;
        self.queue.end(how);
    }

    /// Drop every message not framed yet, and its buffer: nothing unframed may escape after WIRE_END, even if a pending client
    /// upgrade succeeds.
    fn drop_unsent(&mut self) {
        match &mut self.state {
            State::Open(open) => {
                wipe_drop(&mut open.message);
                open.in_message = false;
            }
            State::Dialling(dial) => {
                dial.held = Vec::new();
                dial.held_bytes = 0;
                wipe_drop(&mut dial.message);
                dial.in_message = false;
            }
            _ => {}
        }
    }

    /// `emit(E_HEAD)` on a dialled conn: write the upgrade request.
    fn open_request(
        &mut self,
        h: &impl Crypto,
        head: &[u8],
        initial_body: Option<(u32, &[u8])>,
    ) -> Result<(), Fail> {
        if !matches!(self.state, State::Idle) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "ws: a dialled conn opens one stream",
            ));
        }
        let random = h.key_bytes()?;
        let key = if self.seeded {
            *seeded::KEY
        } else {
            handshake::key_text(&random)
        };
        // The accept is worked out before the request is built: a host that cannot hash leaves no request, which
        // can carry credentials, behind.
        let digest = h.sha1(&handshake::accept_input(&key))?;
        let expected = handshake::accept_value(&digest);
        let (request, offered) = handshake::request(head, &key)?;
        self.state = State::Dialling(Dial {
            expected,
            offered,
            seen: Vec::new(),
            search_from: 0,
            ended: false,
            held: Vec::new(),
            held_bytes: 0,
            message: Vec::new(),
            text: false,
            in_message: false,
            closed: None,
        });
        // Stage a combined BODY before publishing any request records. A rejected body
        // leaves the dial idle, just as a rejected head does.
        if let Some((flags, bytes)) = initial_body {
            if let Err(fail) = self.body(h, flags, bytes) {
                self.state = State::Idle;
                return Err(fail);
            }
            self.given = self.given.saturating_add(bytes.len() as u64);
        }
        // STREAM_OPENED first (rule L2), then the request in wire order: control parts around the place
        // of each sealed value, every slot covered before any payload (rule L9).
        self.queue.push(Item::Opened);
        for seg in request {
            match seg {
                handshake::Seg::Bytes(bytes) => self.queue.write(bytes),
                handshake::Seg::Sealed { slot, len } => {
                    self.queue.push(Item::Sealed { slot, len });
                }
            }
        }
        Ok(())
    }

    /// `emit(E_BODY)`: a fragment of an outbound message.
    fn body(&mut self, h: &impl Crypto, flags: u32, bytes: &[u8]) -> Result<(), Fail> {
        let max = self.max;
        let fin = flags & msg::FIN != 0;
        let text = flags & msg::TEXT != 0;
        let (message, kind, in_message) = match &mut self.state {
            State::Dialling(dial) => {
                if dial.closed.is_some() {
                    wipe_drop(&mut dial.message);
                    dial.in_message = false;
                    return Ok(());
                }
                (&mut dial.message, &mut dial.text, &mut dial.in_message)
            }
            State::Open(open) => {
                if open.over || open.closing {
                    wipe_drop(&mut open.message);
                    open.in_message = false;
                    return Ok(());
                }
                (&mut open.message, &mut open.text, &mut open.in_message)
            }
            State::Idle => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: a message before the upgrade request",
                ))
            }
            State::Answered(_) | State::Done => return Ok(()),
        };
        if !*in_message {
            *kind = text;
            *in_message = true;
        }
        let size = message.len().saturating_add(bytes.len());
        if max > 0 && size > max {
            wipe_drop(message);
            *in_message = false;
            return Err(Fail::failed_because(
                failed::F_LIMIT,
                "ws: the message is over the ceiling",
            ));
        }
        message.extend_from_slice(bytes);
        if !fin {
            return Ok(());
        }
        *in_message = false;
        let whole = Outbound::new(*kind, std::mem::take(message))?;
        if let State::Dialling(dial) = &mut self.state {
            let held_bytes = dial.held_bytes.saturating_add(whole.bytes.len());
            if dial.held.len() >= MAX_HELD_MESSAGES || held_bytes > held_byte_limit(max) {
                return Err(Fail::failed_because(
                    failed::F_LIMIT,
                    "ws: too many messages held before the upgrade answered",
                ));
            }
            dial.held_bytes = held_bytes;
            dial.held.push(whole);
            return Ok(());
        }
        self.send_message(h, whole, FRAME_MAX)
    }

    /// Send a close frame (once) with `code` and `reason`, if the machine is open and its inbound frames did
    /// not fail.
    fn close_frame(&mut self, code: CloseCode, reason: Utf8Bytes) {
        let State::Open(open) = &mut self.state else {
            // A dial whose 101 has not come: what it holds must not go out once the output has ended, and the
            // close frame asked for (the first one) waits for the 101 that opens the machine.
            self.drop_unsent();
            if let State::Dialling(dial) = &mut self.state {
                if dial.closed.is_none() {
                    dial.closed = Some((code, reason));
                }
            }
            return;
        };
        if open.failed.is_some() {
            return;
        }
        wipe_drop(&mut open.message);
        open.in_message = false;
        let wire = open.close(code, reason);
        self.queue.write(wire);
    }

    /// `emit(E_CLOSE)`: core ends the conn by its own decision. The answer is WRITE* only: the bytes already
    /// owed to the far end, then the close frame; nothing else is called on the session afterwards. The
    /// answer's grammar is WIRE_PART* then CLOSE?: no end mark, since the stream's output ends with the
    /// session (rule L4), and a conn whose stream never opened names none.
    fn farewell(&mut self, code: CloseCode) {
        // A STREAM_OPENED or WIRE_SEALED still queued is no record of this answer (core faults it), and the
        // request bytes behind an unwritten sealed value could not stand without it: they go with it.
        let unsent = self
            .queue
            .items
            .iter()
            .position(|item| matches!(item, Item::Opened | Item::Sealed { .. }))
            .unwrap_or(self.queue.items.len());
        self.queue.items.truncate(unsent);
        self.queue.items.retain(|item| {
            matches!(
                item,
                Item::Write(_) | Item::Payload(_) | Item::Conn(_) | Item::Staged { .. }
            )
        });
        self.queue.bytes = self.queue.items.iter().map(Item::weight).sum();
        self.close_frame(code, Utf8Bytes::default());
        if !matches!(self.state, State::Open(_)) {
            self.state = State::Done;
        }
    }

    /// The WAKE_AT time passed: read what was left unread, write what was queued.
    pub(crate) fn timer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        self.stock(h)?;
        match self.state {
            State::Open(_) => self.pump(&[]),
            State::Answered(_) => self.answered_body(),
            _ => {}
        }
        Ok(())
    }

    /// Write as many queued items as the answer takes. What does not fit stays queued, with the wake that writes
    /// it asked for in this same answer (the only time the clock is read).
    pub(crate) fn flush(&mut self, h: &impl HostExt, out: &mut impl Sink) {
        self.flush_with(|| h.mono_ns(), out);
    }

    pub(crate) fn flush_with(&mut self, mut now_ns: impl FnMut() -> u64, out: &mut impl Sink) {
        // A queue that may not fit one answer asks for its wake first: the record is small, and a flush that
        // filled the buffer could not write it afterwards.
        let wake = self.more || (self.queue.has_multiple_records() && self.queue.bytes > FITS);
        if wake && out.wake_at(now_ns()).is_err() {
            return;
        }
        loop {
            self.queue.flush_into(out);
            // Reading stopped at the high-water mark and the queue drained: read on while the answer has room.
            if !(self.queue.items.is_empty() && self.more) {
                break;
            }
            match self.state {
                State::Open(_) => self.pump(&[]),
                State::Answered(_) => self.answered_body(),
                _ => self.more = false,
            }
            if self.queue.items.is_empty() {
                break;
            }
        }
        // No PAUSE or RESUME: this session carries one stream, and the engine bounds what it holds for it
        // by not reading the socket.
        let backed_up = !self.queue.items.is_empty() || self.more;
        if backed_up && !wake {
            // The buffer filled below the estimate, so the wake could not go before the items: it goes after
            // them if it fits.
            let _ = out.wake_at(now_ns());
        }
    }

    /// `emit(E_CLOSE)`'s answer: the queued WRITEs, no other record; what does not fit is dropped (the conn is
    /// closing).
    pub(crate) fn flush_close(&mut self, out: &mut impl Sink) {
        self.queue.flush_into(out);
        self.queue = Queue::default();
    }

    /// Take the whole queue (tests drive the session without an answer buffer).
    #[cfg(test)]
    fn take(&mut self) -> Vec<Item> {
        self.queue.bytes = 0;
        let mut out = Vec::new();
        for item in self.queue.items.drain(..) {
            match item {
                Item::Staged {
                    ref bytes,
                    cursor,
                    payload_at,
                    ended,
                } => {
                    let ctrl_start = cursor.min(payload_at);
                    for chunk in bytes[ctrl_start..payload_at].chunks(PIECE) {
                        out.push(if ended {
                            Item::Conn(chunk.to_vec())
                        } else {
                            Item::Write(chunk.to_vec())
                        });
                    }
                    let pay_start = cursor.max(payload_at);
                    for chunk in bytes[pay_start..].chunks(PIECE) {
                        out.push(if ended {
                            Item::Conn(chunk.to_vec())
                        } else {
                            Item::Payload(chunk.to_vec())
                        });
                    }
                }
                other => out.push(other),
            }
        }
        out
    }
}

/// The nested head records of an answer: H_STATUS, then its lines as PAIR* (names lowercase).
fn head_records(answer: &ResponseHead) -> Result<HeadBuf, Fail> {
    let mut records = HeadBuf::new();
    let full =
        |_: Full| Fail::failed_because(failed::F_LIMIT, "ws: the answer's head does not fit");
    records.status(u32::from(answer.status)).map_err(full)?;
    for (name, value) in &answer.headers {
        records.pair(name, value).map_err(full)?;
    }
    Ok(records)
}

#[cfg(test)]
#[path = "tests/session_tests.rs"]
mod tests;
