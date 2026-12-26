// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single-stream WebSocket session driving `tungstenite` over a bounded outbound record queue.
//! When output overflows `max_out`, reading pauses and a `WAKE_AT` timer drains remaining items.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use busbar_plugin_sdk::http1::{self, BadFraming, Dechunk, ResponseHead};
use busbar_plugin_sdk::typed::transport::{close, msg, Head, HeadBuf, HeadWrite, Sink};
use busbar_plugin_sdk::typed::Full;
use tungstenite::error::ProtocolError;
use tungstenite::protocol::frame::coding::{CloseCode, Data, OpCode};
use tungstenite::protocol::frame::FrameHeader;
use tungstenite::protocol::{CloseFrame, MaskSource, Role, WebSocketConfig, WebSocketContext};
use tungstenite::{Bytes, Error as WsError, Message, Utf8Bytes};

use crate::handshake::{self, ACCEPT_TEXT_LEN, KEY_BYTES, SHA1_BYTES, SWITCHING_PROTOCOLS};
use crate::parts::{self, piece};
use crate::scan::{unmask_into, TextScan};

const STREAM: u64 = 1;

/// Tungstenite zero-fills the read buffer per call; 4 KiB minimizes overhead.
const READ_CHUNK: usize = 4 * 1024;

const MAX_HELD_MESSAGES: usize = 64;

/// Queued answer byte threshold above which reading pauses.
const HIGH_WATER: usize = 1 << 20;

const UNREAD_SHRINK_CAP: usize = 64 * 1024;

/// Largest drained frame buffer kept for the next outbound frame.
const SPARE_CAP: usize = 64 * 1024;

const QUEUE_ITEMS_SHRINK_CAP: usize = 256;

/// RFC 6455 section 5.5 control frame payload ceiling.
const MIN_CONTROL_FRAME_MAX: usize = 125;

/// Upper bound on per-record framing overhead (header, fixed fields, and 8-byte alignment).
const RECORD_OVERHEAD: usize = 32;

/// What [`RECORD_OVERHEAD`] may overstate of one part record.
const RECORD_SLACK: usize = 8;

/// Cap single-frame allocation because tungstenite pre-reserves the declared header length.
const FRAME_MAX: usize = 1 << 30;

/// Maximum record slice size so every record fits any core `max_out` buffer.
const PIECE: usize = 32 * 1024;

/// Queue byte threshold one answer holds without a wake: the smallest answer cap of any engine (256 KiB), less
/// room for the `TAKEN`, `SESSION` and `WAKE_AT` records beside the queue.
const FITS: usize = 256 * 1024 - 64;

/// Answer room one close frame takes: its record, the longest header and the longest control payload.
const CLOSE_ROOM: usize = RECORD_OVERHEAD + 14 + MIN_CONTROL_FRAME_MAX;
const _: () = assert!(CLOSE_ROOM < FITS);

/// RFC 6455 section 5.5 max close reason bytes (125 minus 2-byte status code).
const REASON_MAX: usize = 123;

#[derive(Debug, PartialEq, Eq)]
enum Item {
    /// Stream control wire part.
    Write(Vec<u8>),
    /// Stream payload wire part.
    Payload(Vec<u8>),
    /// Connection wire part (stream 0).
    Conn(Vec<u8>),
    /// Staged frame buffer drained in `<= PIECE` chunks without re-copying; wiped on drain/drop.
    Staged {
        bytes: Vec<u8>,
        cursor: usize,
        payload_at: usize,
        ended: bool,
    },
    /// Sealed credential slot filled by core.
    Sealed { slot: u32, len: u32 },
    /// Stream wire end mark.
    WireEnd { how: u32, arg: u32 },
    /// Nested response head records.
    Head { end: bool, records: HeadBuf },
    /// Message fragment body view.
    Body { flags: u32, bytes: Bytes },
    /// Clean stream end.
    End,
    /// Stream reset with close code.
    Reset(u32),
    /// Client stream opened.
    Opened,
    /// Connection close (graceful or abort).
    Close { abort: bool },
}

impl Item {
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
    /// Wipe outbound buffers on drop because dialled heads can carry credentials.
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

fn wipe(buf: &mut Vec<u8>) {
    wipe_bytes(buf);
    buf.clear();
}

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

/// Wipe and drop everything past `len`.
fn wipe_tail(buf: &mut Vec<u8>, len: usize) {
    wipe_bytes(&mut buf[len..]);
    buf.truncate(len);
}

/// Drop the first `n` bytes, wiping what the move leaves behind.
fn wipe_front(buf: &mut Vec<u8>, n: usize) {
    buf.copy_within(n.., 0);
    let rest = buf.len() - n;
    wipe_tail(buf, rest);
}

fn held_byte_limit(max: usize) -> usize {
    max.max(HIGH_WATER)
}

#[derive(Default)]
struct Queue {
    items: VecDeque<Item>,
    bytes: usize,
    /// Set once `WireEnd` is queued; later wire parts must target stream 0.
    ended: bool,
    /// A drained, wiped frame buffer for the next outbound frame.
    spare: Vec<u8>,
    /// The most bytes a full answer was seen to hold (a lower bound; engines differ).
    answer_room: usize,
}

impl Queue {
    fn push(&mut self, item: Item) {
        self.bytes += item.weight();
        self.items.push_back(item);
    }

    fn flush_into(&mut self, out: &mut impl Sink) {
        let mut sent = 0_usize;
        while let Some(front) = self.items.front_mut() {
            let before = front.weight();
            match front.flush_step(out) {
                Ok(true) => {
                    self.bytes -= before;
                    sent += before.saturating_sub(RECORD_SLACK);
                    if let Item::Staged { bytes, .. } = front {
                        if bytes.capacity() <= SPARE_CAP && bytes.capacity() > self.spare.capacity()
                        {
                            bytes.clear();
                            self.spare = std::mem::take(bytes);
                        }
                    }
                    self.items.pop_front();
                }
                Ok(false) => {
                    let after = front.weight();
                    self.bytes -= before - after;
                    sent += (before - after).saturating_sub(RECORD_SLACK);
                }
                Err(Full) => {
                    self.answer_room = self.answer_room.max(sent);
                    break;
                }
            }
        }
        if self.items.is_empty() && self.items.capacity() > QUEUE_ITEMS_SHRINK_CAP {
            self.items.shrink_to(QUEUE_ITEMS_SHRINK_CAP);
        }
    }

    /// Keep the whole frames that one answer can hold together with a close frame, so the close frame follows a
    /// frame that ended. `close_queued`: the last item already carries it. False when the frame in progress or that
    /// close frame does not fit.
    fn cut_to_answer(&mut self, close_queued: bool) -> bool {
        let mut room = self.answer_room.max(FITS) - CLOSE_ROOM;
        let mut cut = false;
        for behind in (0..self.items.len()).rev() {
            let Some(item) = self.items.pop_front() else {
                break;
            };
            let closes = close_queued && behind == 0;
            if closes {
                room += CLOSE_ROOM;
            }
            let weight = item.weight();
            if weight <= room && (closes || !cut) {
                room -= weight;
                self.items.push_back(item);
                continue;
            }
            cut = true;
            self.bytes -= weight;
            if closes || matches!(item, Item::Staged { cursor, .. } if cursor > 0) {
                self.items.clear();
                self.bytes = 0;
                return false;
            }
        }
        true
    }

    fn has_multiple_records(&self) -> bool {
        self.items.len() > 1
            || self
                .items
                .front()
                .is_some_and(|item| item.record_count() > 1)
    }

    fn write(&mut self, wire: Vec<u8>) {
        if wire.len() > PIECE {
            let payload_at = wire.len();
            self.push(Item::Staged {
                bytes: wire,
                cursor: 0,
                payload_at,
                ended: self.ended,
            });
        } else if !wire.is_empty() {
            self.push_part(wire, false);
        }
    }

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

    fn end(&mut self, how: u32) {
        if !self.ended {
            self.ended = true;
            self.push(Item::WireEnd { how, arg: 0 });
        }
    }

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

    fn finish(&mut self, failed: Option<CloseCode>, abort: bool) {
        self.end(parts::END_FAILED);
        self.push(match failed {
            Some(code) => Item::Reset(u32::from(u16::from(code))),
            None => Item::End,
        });
        self.push(Item::Close { abort });
    }
}

/// Zero-copy `Read`/`Write` adapter feeding tungstenite directly from caller slices.
struct Wire<'a> {
    unread: &'a [u8],
    ended: bool,
    out: &'a mut Vec<u8>,
}

impl<'a> Wire<'a> {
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

const MASK_STOCK: usize = 4096;
const MASK_LOW: usize = 2048;

/// Data frames draw their masks from a stock of their own; `DATA_MASK_LOW` covers every held message.
const DATA_MASK_STOCK: usize = 1024;
const DATA_MASK_LOW: usize = 512;
const _: () = assert!(DATA_MASK_LOW >= 4 * MAX_HELD_MESSAGES);
const _: () = assert!(DATA_MASK_LOW < DATA_MASK_STOCK);

/// Minimum mask bytes before a read so pong and close replies cannot exhaust the stock.
const MASK_READ_RESERVE: usize = 64;

/// Single-owner host-sourced client frame mask stock (RFC 6455 section 5.3); avoids linking `rand`
/// and removes per-frame mutex locking. Fails closed if exhausted rather than repeating masks.
struct MaskStock {
    bytes: Vec<u8>,
    at: usize,
    /// Remaining mask bytes in `bytes[at..]`, read lock-free by [`Session`] to schedule refills.
    remaining: Arc<AtomicUsize>,
}

impl MaskStock {
    /// Refill in place with `len` fresh bytes from the host (zeros for a seeded dial). A failed draw leaves the stock
    /// empty, never predictable.
    fn refill(&mut self, h: &impl Crypto, seeded: bool, len: usize) -> Result<(), Fail> {
        wipe(&mut self.bytes);
        self.at = 0;
        self.remaining.store(0, Ordering::Release);
        self.bytes.resize(len, 0);
        if !seeded {
            if let Err(fail) = h.mask_bytes(&mut self.bytes) {
                wipe(&mut self.bytes);
                return Err(fail);
            }
        }
        self.remaining.store(len, Ordering::Release);
        Ok(())
    }

    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }
}

impl Drop for MaskStock {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

impl MaskSource for MaskStock {
    fn fill(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let Some(masks) = self.bytes[self.at..].get(..buf.len()) else {
            return Err(std::io::Error::other("ws: the mask stock ran out"));
        };
        buf.copy_from_slice(masks);
        wipe_bytes(&mut self.bytes[self.at..self.at + buf.len()]);
        self.at += buf.len();
        self.remaining
            .store(self.bytes.len() - self.at, Ordering::Release);
        Ok(())
    }
}

/// Client mask refill state owned by [`Session`]. Tungstenite masks the control frames from the [`MaskStock`]
/// moved into its context on open/refill; the session masks its own data frames from `data`.
struct MaskState {
    remaining: Arc<AtomicUsize>,
    pending: Option<MaskStock>,
    data: MaskStock,
}

impl Default for MaskState {
    fn default() -> Self {
        Self {
            remaining: Arc::new(AtomicUsize::new(0)),
            pending: None,
            data: MaskStock {
                bytes: Vec::new(),
                at: 0,
                remaining: Arc::default(),
            },
        }
    }
}

impl MaskState {
    fn low(&self) -> bool {
        self.remaining.load(Ordering::Acquire) < MASK_READ_RESERVE
    }
}

/// Deterministic dial key/mask for `test-seeded` builds only; disabled in shipped builds.
mod seeded {
    /// RFC 6455 section 1.3 example key.
    pub(super) const KEY: &[u8; crate::handshake::KEY_TEXT_LEN] = b"dGhlIHNhbXBsZSBub25jZQ==";
}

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

fn close_code_for(reason: u32) -> CloseCode {
    match reason {
        close::NORMAL => CloseCode::Normal,
        close::DRAIN => CloseCode::Restart,
        close::REVOKED => CloseCode::Policy,
        close::TIMEOUT => CloseCode::Again,
        _ => CloseCode::Error,
    }
}

fn close_code_of_status(status: u32) -> CloseCode {
    match status {
        400..=499 => CloseCode::Policy,
        _ => CloseCode::Error,
    }
}

fn close_code_of_reset(code: u32) -> CloseCode {
    if code == piece::RESET_STALLED {
        return CloseCode::Again;
    }
    match u16::try_from(code).map(CloseCode::from) {
        Ok(c) if (1000..=4999).contains(&u16::from(c)) && c.is_allowed() => c,
        _ => CloseCode::Error,
    }
}

/// Map read errors to RFC 6455 section 7.4.1 close codes (`1006` is never sent on the wire).
fn failure_code(e: &WsError) -> CloseCode {
    match e {
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => CloseCode::Abnormal,
        WsError::Protocol(_) => CloseCode::Protocol,
        WsError::Utf8(_) => CloseCode::Invalid,
        WsError::Capacity(_) => CloseCode::Size,
        _ => CloseCode::Abnormal,
    }
}

fn cut(text: &[u8]) -> Utf8Bytes {
    // A scalar starting before the cutoff may need three more bytes to decode.
    let text = String::from_utf8_lossy(&text[..text.len().min(REASON_MAX + 3)]);
    text[..text.floor_char_boundary(REASON_MAX)].into()
}

struct Open {
    ws: Box<WebSocketContext>,
    scan: TextScan,
    unread: Vec<u8>,
    unread_pos: usize,
    ended: bool,
    message: Vec<u8>,
    text: bool,
    in_message: bool,
    failed: Option<CloseCode>,
    over: bool,
    closing: bool,
}

impl Open {
    fn new(role: Role, mut scan: TextScan, max: usize) -> Self {
        scan.set_max(max);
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

    /// The close frame, written into the empty buffer `out`; nothing once one was written.
    fn close(&mut self, code: CloseCode, reason: Utf8Bytes, mut out: Vec<u8>) -> Vec<u8> {
        if !self.closing {
            self.closing = true;
            let frame = CloseFrame { code, reason };
            let _ = self.ws.close(&mut Wire::writer(&mut out), Some(frame));
        }
        out
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        wipe(&mut self.unread);
        wipe(&mut self.message);
    }
}

/// Complete outbound message; text UTF-8 is validated once before framing.
struct Outbound {
    kind: Data,
    bytes: Vec<u8>,
}

impl Outbound {
    fn new(text: bool, bytes: Vec<u8>) -> Result<Self, Fail> {
        // Owned before it is judged: a refused message is wiped on drop.
        let mut message = Self {
            kind: Data::Binary,
            bytes,
        };
        message.kind = judged_kind(text, &message.bytes)?;
        Ok(message)
    }
}

impl Drop for Outbound {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
    }
}

struct Dial {
    expected: [u8; ACCEPT_TEXT_LEN],
    offered: Vec<Vec<u8>>,
    seen: Vec<u8>,
    search_from: usize,
    ended: bool,
    held: Vec<Outbound>,
    held_bytes: usize,
    message: Vec<u8>,
    text: bool,
    in_message: bool,
    closed: Option<(CloseCode, Utf8Bytes)>,
}

impl Drop for Dial {
    fn drop(&mut self) {
        wipe(&mut self.seen);
        wipe(&mut self.message);
    }
}

struct Answered {
    inbound: VecDeque<u8>,
    chunk_buf: VecDeque<u8>,
    body_buf: Vec<u8>,
    ended: bool,
    left: Option<u64>,
    chunked: Option<Box<Dechunk>>,
}

impl Drop for Answered {
    fn drop(&mut self) {
        wipe_deque(&mut self.inbound);
        wipe_deque(&mut self.chunk_buf);
        wipe(&mut self.body_buf);
    }
}

enum State {
    Idle,
    Dialling(Dial),
    Answered(Answered),
    Open(Open),
    Done,
}

/// Active WebSocket transport session returned by `Transport::begin`.
pub struct Session {
    state: State,
    max: usize,
    queue: Queue,
    /// Engine body bytes given vs. framed payload bytes; must match for `END_FLUSH`.
    given: u64,
    payload_out: u64,
    more: bool,
    masks: Option<MaskState>,
    /// Deterministic key and zero masks for `test-seeded` tests only; always `false` in shipped builds.
    seeded: bool,
    unframed: usize,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("queued", &self.queue.items.len())
            .finish_non_exhaustive()
    }
}

/// Host crypto boundary for SHA-1 accept digests, handshake keys, and client frame masks.
pub(crate) trait Crypto {
    fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail>;
    fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail>;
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

fn not_utf8() -> Fail {
    Fail::refused_because(refused::R_INVALID, "ws: a text message is not UTF-8")
}

fn over_ceiling() -> Fail {
    Fail::failed_because(failed::F_LIMIT, "ws: the message is over the ceiling")
}

/// The frame kind of a whole message; a text message must be UTF-8.
fn judged_kind(text: bool, bytes: &[u8]) -> Result<Data, Fail> {
    if !text {
        return Ok(Data::Binary);
    }
    match std::str::from_utf8(bytes) {
        Ok(_) => Ok(Data::Text),
        Err(_) => Err(not_utf8()),
    }
}

impl Session {
    fn new(state: State, max: usize, masks: Option<MaskState>) -> Self {
        Session {
            state,
            max,
            queue: Queue::default(),
            given: 0,
            payload_out: 0,
            more: false,
            masks,
            seeded: false,
            unframed: 0,
        }
    }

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

    pub(crate) fn dialled(max: usize) -> Session {
        Session::dialled_with(max, cfg!(feature = "test-seeded"))
    }

    fn dialled_with(max: usize, seeded: bool) -> Session {
        let mut session = Session::new(State::Idle, max, Some(MaskState::default()));
        session.seeded = seeded;
        session
    }

    /// Replenish client mask stock from the host while a host handle is available.
    fn stock(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        let Some(masks) = &mut self.masks else {
            return Ok(());
        };
        // Only an open connection frames data: a dial draws its control masks and its key, nothing else.
        if matches!(self.state, State::Open(_)) && masks.data.left() < DATA_MASK_LOW {
            masks.data.refill(h, self.seeded, DATA_MASK_STOCK)?;
        }
        if masks.remaining.load(Ordering::Acquire) >= MASK_LOW {
            return Ok(());
        }
        let mut fresh = vec![0_u8; MASK_STOCK];
        if !self.seeded {
            if let Err(fail) = h.mask_bytes(&mut fresh) {
                wipe(&mut fresh);
                return Err(fail);
            }
        }
        masks.remaining.store(MASK_STOCK, Ordering::Release);
        let stock = MaskStock {
            bytes: fresh,
            at: 0,
            remaining: Arc::clone(&masks.remaining),
        };
        if let State::Open(open) = &mut self.state {
            open.ws.set_mask_source(stock);
        } else {
            masks.pending = Some(stock);
        }
        Ok(())
    }

    /// Ingest bytes from the connection (empty = EOF) and return exact consumed byte count.
    pub(crate) fn ingest(&mut self, h: &impl Crypto, bytes: &[u8]) -> Result<usize, Fail> {
        self.stock(h)?;
        self.unframed = 0;
        match &mut self.state {
            State::Open(open) => {
                if bytes.is_empty() {
                    open.ended = true;
                }
                if open.over || open.scan.stopped() {
                    // RFC 6455 section 1.4: what follows a close is discarded. Leaving it would answer TAKEN 0 for
                    // as long as earlier messages are still going out.
                    self.pump(&[]);
                    return Ok(bytes.len());
                }
                if !bytes.is_empty() {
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
                let (take, excess) = if answered.chunked.is_none() {
                    if let Some(left) = answered.left {
                        let rem = left.saturating_sub(answered.inbound.len() as u64);
                        let allow = usize::try_from(rem).unwrap_or(bytes.len()).min(bytes.len());
                        (allow, bytes.len() - allow)
                    } else {
                        (bytes.len(), 0)
                    }
                } else {
                    (bytes.len(), 0)
                };
                answered.inbound.extend(&bytes[..take]);
                answered.ended |= bytes.is_empty();
                self.unframed = excess;
                self.answered_body();
            }
            State::Idle | State::Done => self.unframed = bytes.len(),
        }
        // Core ends a dialled session at its first untaken byte: with more than one answer still to deliver, that
        // would cut off what came ahead of it.
        if self.masks.is_some() && (self.more || self.queue.bytes > FITS) {
            self.unframed = 0;
        }
        Ok(bytes.len() - self.unframed.min(bytes.len()))
    }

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
            return;
        }
        // What the scan left unjudged is never framed, so it is neither read nor held.
        let unjudged = self.unframed.min(bytes.len());
        let feed = &bytes[..bytes.len() - unjudged];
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
            // Pause reading if mask stock is low; only a host-bearing call can replenish it.
            if self.queue.bytes + wire.out.len() >= HIGH_WATER
                || self.masks.as_ref().is_some_and(MaskState::low)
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
        // Defer scan error until paused reads drain so preceding valid messages are delivered first.
        if !self.more && matches!(open.failed, None | Some(CloseCode::Abnormal)) {
            if open.scan.protocol_error {
                open.failed = Some(CloseCode::Protocol);
            } else if open.scan.bad {
                open.failed = Some(CloseCode::Invalid);
            }
        }
        ended |= open.failed.is_some();
        let _ = open.ws.flush(&mut wire);
        let oversized = if open.failed == Some(CloseCode::Size) {
            open.scan.oversized_unjudged().saturating_sub(unjudged)
        } else {
            0
        };
        let tail_unframed = unjudged + oversized.max(wire.unread.len().min(feed.len()));
        if ended {
            self.unframed = tail_unframed.min(bytes.len());
        }
        // Preserve `scan.unjudged()` while paused so bytes behind a bad byte or close stay untaken.
        self.more &= !ended;
        let remaining = wire.unread.len();
        let consumed = unread_len - remaining;
        if self.more && remaining > unread_cap {
            // Unread backlog exceeded cap while paused: fail closed, preserving any 1002/1007 scan verdict.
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
                held.clear();
                held.extend_from_slice(&feed[consumed..]);
                open.unread = held;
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

    fn finish_inbound(&mut self) {
        let State::Open(open) = &mut self.state else {
            return;
        };
        open.over = true;
        let failed = open.failed;
        if let Some(code) = failed.filter(|code| *code != CloseCode::Abnormal) {
            let spare = std::mem::take(&mut self.queue.spare);
            let wire = open.close(code, Utf8Bytes::default(), spare);
            self.queue.write(wire);
        }
        self.queue
            .finish(failed, failed == Some(CloseCode::Abnormal));
    }

    fn answer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        let State::Dialling(dial) = &mut self.state else {
            return Ok(());
        };
        // Skip 1xx informational responses other than 101.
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
                    wipe_front(&mut dial.seen, skip);
                    dial.search_from = dial.seen.len().saturating_sub(http1::HEAD_END.len() - 1);
                    return Ok(());
                }
                Err(why) => return Err(protocol(why)),
            };
            if !(100..200).contains(&answer.status) || answer.status == SWITCHING_PROTOCOLS {
                break answer;
            }
            skip += answer.head_len;
            dial.search_from = 0;
        };
        wipe_front(&mut dial.seen, skip);
        let State::Dialling(mut dial) = std::mem::replace(&mut self.state, State::Done) else {
            return Ok(());
        };
        if answer.status == SWITCHING_PROTOCOLS {
            let switched = self.switch(h, &answer, &mut dial);
            wipe(&mut dial.seen);
            return switched;
        }
        wipe_front(&mut dial.seen, answer.head_len);
        let rest_len = dial.seen.len();
        let bodiless = matches!(answer.status, 204 | 304);
        // Unknown transfer coding or invalid length: deliver head and fail the stream.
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
                let mut rest = std::mem::take(&mut dial.seen);
                let excess = match left {
                    Some(l) if chunked.is_none() => {
                        let allow = usize::try_from(l).unwrap_or(rest.len()).min(rest.len());
                        wipe_tail(&mut rest, allow);
                        rest_len - allow
                    }
                    _ => 0,
                };
                self.queue.push(Item::Head {
                    end: left == Some(0),
                    records,
                });
                self.unframed = excess;
                self.state = State::Answered(Answered {
                    inbound: rest.into(),
                    chunk_buf: VecDeque::new(),
                    body_buf: Vec::new(),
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
        open.message = std::mem::take(&mut dial.message);
        open.text = dial.text;
        open.in_message = dial.in_message;
        if let Some(masks) = &mut self.masks {
            if let Some(stock) = masks.pending.take() {
                open.ws.set_mask_source(stock);
            }
        }
        open.scan.feed(rest);
        self.unframed = open.scan.unjudged();
        open.ended = dial.ended;
        self.state = State::Open(open);
        self.stock(h)?;
        if let Some((code, reason)) = dial.closed.take() {
            // Output ended before 101: send deferred close frame instead of held messages.
            self.close_frame(code, reason);
        } else {
            for message in dial.held.drain(..) {
                self.send_message(h, message, FRAME_MAX)?;
            }
        }
        self.pump(rest);
        Ok(())
    }

    fn answered_body(&mut self) {
        let State::Answered(a) = &mut self.state else {
            return;
        };
        if a.left == Some(0) && a.chunked.is_none() {
            let dropped = a.inbound.len();
            wipe_deque(&mut a.inbound);
            self.more = false;
            self.unframed = self.unframed.saturating_add(dropped);
            self.state = State::Done;
            self.queue.finish(None, false);
            return;
        }
        if self.queue.bytes >= HIGH_WATER {
            self.more = true;
            return;
        }
        let mut body = std::mem::take(&mut a.body_buf);
        body.clear();
        let room = HIGH_WATER.saturating_sub(self.queue.bytes);
        let finished = if let Some(decoder) = a.chunked.as_mut() {
            a.chunk_buf.clear();
            let mut fed = None;
            loop {
                if !a.inbound.is_empty() && body.len() < room {
                    let take = (room - body.len()).clamp(64, PIECE).min(a.inbound.len());
                    a.chunk_buf.extend(a.inbound.drain(..take));
                }
                match decoder.feed(&mut a.chunk_buf, &mut body) {
                    Some(whole) => {
                        fed = Some(whole);
                        break;
                    }
                    None if a.inbound.is_empty() => {
                        if a.ended && a.chunk_buf.is_empty() {
                            fed = Some(false);
                        }
                        break;
                    }
                    None if body.len() >= room => break,
                    None => {}
                }
            }
            for b in a.chunk_buf.iter().rev().copied() {
                a.inbound.push_front(b);
            }
            wipe_deque(&mut a.chunk_buf);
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
        } else {
            a.body_buf = body;
        }
        if let Some(whole) = finished {
            self.more = false;
            self.unframed = self.unframed.saturating_add(a.inbound.len());
            wipe_deque(&mut a.inbound);
            self.state = State::Done;
            self.queue
                .finish((!whole).then_some(CloseCode::Protocol), !whole);
        } else {
            self.more = !a.inbound.is_empty() && self.queue.bytes >= HIGH_WATER;
        }
    }

    /// Split an owned, already-validated message across frames. It stays whole and its own: dropping it, sent or
    /// not, wipes it.
    fn send_message(
        &mut self,
        h: &impl Crypto,
        message: Outbound,
        frame_max: usize,
    ) -> Result<(), Fail> {
        let sent = self.send_payload(h, message.kind, &message.bytes, frame_max);
        drop(message);
        sent
    }

    /// Split an already-validated payload across frames, refreshing client masks between frames.
    fn send_payload(
        &mut self,
        h: &impl Crypto,
        mut kind: Data,
        mut bytes: &[u8],
        frame_max: usize,
    ) -> Result<(), Fail> {
        debug_assert!(frame_max > 0);
        loop {
            let (payload, rest) = bytes.split_at(bytes.len().min(frame_max));
            let fin = rest.is_empty();
            self.send_frame(kind, fin, payload)?;
            if fin {
                return Ok(());
            }
            self.stock(h)?;
            bytes = rest;
            kind = Data::Continue;
        }
    }

    /// Frame one data payload straight into the queue. Tungstenite would keep a second plaintext copy, in a write
    /// buffer that never shrinks; it writes the control frames only.
    fn send_frame(&mut self, kind: Data, fin: bool, payload: &[u8]) -> Result<(), Fail> {
        if !matches!(&self.state, State::Open(open) if open.ws.can_write()) {
            return Err(Fail::failed_because(
                failed::F_UNAVAILABLE,
                "ws: the connection is not open",
            ));
        }
        let mask = match &mut self.masks {
            Some(masks) => {
                let mut mask = [0; 4];
                masks.data.fill(&mut mask).map_err(|_| {
                    Fail::failed_because(failed::F_UNAVAILABLE, "ws: the mask stock ran out")
                })?;
                Some(mask)
            }
            None => None,
        };
        let header = FrameHeader {
            is_final: fin,
            opcode: OpCode::Data(kind),
            mask,
            ..FrameHeader::default()
        };
        let len = payload.len() as u64;
        let mut out = std::mem::take(&mut self.queue.spare);
        out.reserve_exact(header.len(len) + payload.len());
        header.format(len, &mut out).map_err(|_| {
            Fail::failed_because(failed::F_UNAVAILABLE, "ws: a frame header was not written")
        })?;
        let payload_at = out.len();
        if let Some(mask) = mask {
            out.resize(payload_at + payload.len(), 0);
            unmask_into(&mut out[payload_at..], payload, mask);
        } else {
            out.extend_from_slice(payload);
        }
        self.queue.frame(out, payload.len());
        self.payload_out = self.payload_out.saturating_add(len);
        Ok(())
    }

    pub(crate) fn emit(
        &mut self,
        h: &impl Crypto,
        pieces: u32,
        arg: u32,
        blobs: &[&[u8]],
    ) -> Result<(), Fail> {
        if pieces == piece::REFUSE && !(400..=599).contains(&(arg & 0xFFFF)) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "ws: a refusal's status is not 4xx or 5xx",
            ));
        }
        self.stock(h)?;
        if pieces & piece::TOGETHER != 0 && pieces & !piece::TOGETHER == 0 {
            let mut blobs = blobs.iter().copied();
            let head = (pieces & piece::HEAD != 0).then(|| blobs.next().unwrap_or_default());
            let body = (pieces & piece::BODY != 0).then(|| blobs.next().unwrap_or_default());
            if let Some(head) = head.filter(|_| self.masks.is_some()) {
                self.open_request(h, head, body.map(|bytes| (arg, bytes)))?;
            } else if let Some(bytes) = body {
                let count_given = match &self.state {
                    State::Open(open) => !(open.over || open.closing),
                    State::Dialling(dial) => dial.closed.is_none(),
                    State::Idle => true,
                    State::Answered(_) | State::Done => false,
                };
                if count_given {
                    self.given = self.given.saturating_add(bytes.len() as u64);
                }
                self.body(h, arg, bytes)?;
            }
            if pieces & piece::END != 0 {
                let how = self.output_end();
                // An open peer is told when part of a message was lost. Ending before the 101 drops what the dial
                // holds by design, and closes as normal.
                let lost = how == parts::END_FAILED && matches!(self.state, State::Open(_));
                let code = if lost {
                    CloseCode::Error
                } else {
                    CloseCode::Normal
                };
                self.close_frame(code, Utf8Bytes::default());
                self.queue.end(how);
            }
            return Ok(());
        }
        match pieces {
            piece::RESET => {
                self.close_frame(close_code_of_reset(arg), Utf8Bytes::default());
                self.queue.end(parts::END_FAILED);
            }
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

    fn output_end(&self) -> u32 {
        if matches!(&self.state, State::Open(open) if !open.in_message)
            && self.payload_out == self.given
        {
            parts::END_FLUSH
        } else {
            parts::END_FAILED
        }
    }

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
        // Compute accept digest before building the request so host hash errors leave no request queued.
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
        // Validate combined BODY before queueing Opened so errors leave state Idle.
        if let Some((flags, bytes)) = initial_body {
            if let Err(fail) = self.body(h, flags, bytes) {
                self.state = State::Idle;
                return Err(fail);
            }
            self.given = self.given.saturating_add(bytes.len() as u64);
        }
        // Queue Opened before request parts so sealed slots precede any payload.
        self.queue.push(Item::Opened);
        for mut seg in request {
            match seg {
                handshake::Seg::Bytes(ref mut bytes) => {
                    self.queue.write(std::mem::take(bytes));
                }
                handshake::Seg::Sealed { slot, len } => {
                    self.queue.push(Item::Sealed { slot, len });
                }
            }
        }
        Ok(())
    }

    fn body(&mut self, h: &impl Crypto, flags: u32, bytes: &[u8]) -> Result<(), Fail> {
        let max = self.max;
        let fin = flags & msg::FIN != 0;
        let text = flags & msg::TEXT != 0;
        // A whole message in one piece is framed straight from the engine's bytes, with no plaintext copy to
        // accumulate. `in_message` decides, not an empty buffer: an empty first fragment already fixed the kind.
        let single = fin
            && matches!(&self.state, State::Open(open)
                if !(open.in_message || open.over || open.closing) && open.ws.can_write());
        if single {
            if max > 0 && bytes.len() > max {
                return Err(over_ceiling());
            }
            let kind = judged_kind(text, bytes)?;
            return self.send_payload(h, kind, bytes, FRAME_MAX);
        }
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
            return Err(over_ceiling());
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

    fn close_frame(&mut self, code: CloseCode, reason: Utf8Bytes) {
        let State::Open(open) = &mut self.state else {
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
        let spare = std::mem::take(&mut self.queue.spare);
        let wire = open.close(code, reason, spare);
        self.queue.write(wire);
    }

    /// Drain the pending writes one answer can finish and append a close frame, or abort when the frame in progress
    /// cannot end; `E_CLOSE` replies allow only wire parts and one `CLOSE`.
    fn farewell(&mut self, code: CloseCode) {
        // Drop unsent Opened/Sealed records and trailing request bytes that depend on them.
        let count = self.queue.items.len();
        let mut keep = true;
        let mut bytes = 0_usize;
        for _ in 0..count {
            if let Some(item) = self.queue.items.pop_front() {
                if matches!(item, Item::Opened | Item::Sealed { .. }) {
                    keep = false;
                }
                if keep
                    && matches!(
                        item,
                        Item::Write(_) | Item::Payload(_) | Item::Conn(_) | Item::Staged { .. }
                    )
                {
                    bytes += item.weight();
                    self.queue.items.push_back(item);
                }
            }
        }
        self.queue.bytes = bytes;
        let close_queued = matches!(&self.state, State::Open(open) if open.over || open.closing);
        if self.queue.cut_to_answer(close_queued) {
            self.close_frame(code, Utf8Bytes::default());
        } else {
            self.drop_unsent();
            self.queue.push(Item::Close { abort: true });
        }
        if !matches!(self.state, State::Open(_)) {
            self.state = State::Done;
        }
    }

    pub(crate) fn timer(&mut self, h: &impl Crypto) -> Result<(), Fail> {
        self.stock(h)?;
        match self.state {
            State::Open(_) => self.pump(&[]),
            State::Answered(_) => self.answered_body(),
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn flush(&mut self, h: &impl HostExt, out: &mut impl Sink) {
        self.flush_with(|| h.mono_ns(), out);
    }

    pub(crate) fn flush_with(&mut self, mut now_ns: impl FnMut() -> u64, out: &mut impl Sink) {
        // Reserve wake_at first when queued output may overflow the answer buffer.
        let wake = self.more || (self.queue.has_multiple_records() && self.queue.bytes > FITS);
        if wake && out.wake_at(now_ns()).is_err() {
            return;
        }
        loop {
            self.queue.flush_into(out);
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
        let backed_up = !self.queue.items.is_empty() || self.more;
        if backed_up && !wake {
            // Buffer filled below estimate: append wake_at if room remains.
            let _ = out.wake_at(now_ns());
        }
    }

    pub(crate) fn flush_close(&mut self, out: &mut impl Sink) {
        self.queue.flush_into(out);
        self.queue = Queue::default();
    }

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

fn head_records(answer: &ResponseHead) -> Result<HeadBuf, Fail> {
    let mut records = HeadBuf::new();
    let full = || Fail::failed_because(failed::F_LIMIT, "ws: the answer's head does not fit");
    records
        .status(u32::from(answer.status))
        .map_err(|_| full())?;
    for (name, value) in &answer.headers {
        records.pair(name, value).map_err(|_| full())?;
        if RECORD_OVERHEAD + records.len() > FITS {
            return Err(full());
        }
    }
    Ok(records)
}

#[cfg(test)]
#[path = "tests/session_tests.rs"]
mod tests;
