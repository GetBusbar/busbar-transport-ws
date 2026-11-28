// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The records of the transport kind's one output model, as this image writes them (transport 2.0): every
//! byte for the far end is a WIRE_PART naming its stream and class, a sealed value's place is a WIRE_SEALED,
//! and the stream's output ends with one WIRE_END. This image frames by hand, so it labels by hand: there is
//! no serializer to ask.
//!
//! The numbers are the contract's (`kinds/transport.rs`); the fixed parts are written here byte by byte so
//! the image depends on nothing but the record writer. When the contract's own `part` / `end` writers land,
//! this file is three one-line calls.

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::records::{Full, Writer};

/// WIRE_PART: `{ stream: u64, class: u32, _r: u32 }` then the bytes (not empty).
const WIRE_PART: u16 = 0x0119;
/// WIRE_END: `{ stream: u64, how: u32, arg: u32 }`.
const WIRE_END: u16 = 0x011A;
/// WIRE_SEALED: `{ stream: u64, slot: u32, offset: u32, len: u32, _r: u32 }`.
const WIRE_SEALED: u16 = 0x011B;
/// SESSION: `{ flags: u32, stream_window: u32, conn_window: u32, _r: u32 }`, first in `begin`'s answer.
const SESSION: u16 = 0x011C;

/// Everything that is not a body byte the engine gave: handshakes, frame headers, control frames.
pub(crate) const WIRE_CONTROL: u32 = 1;
/// A byte that carries one byte of a BODY piece the engine emitted, masked or not.
pub(crate) const WIRE_PAYLOAD: u32 = 2;
/// The message is complete on the wire once flushed through this point.
pub(crate) const END_FLUSH: u32 = 1;
/// The session will write nothing more for a message it did not complete.
pub(crate) const END_FAILED: u32 = 3;

/// Terminal emit argument from engine ABI 8bdc23b201: end stream output, retain the connection for E_CLOSE.
pub(crate) const E_DEFER_CLOSE: u32 = 1 << 31;

/// `emit`'s pieces: a set in the fixed order HEAD, BODY, TRAILERS, END; RESET, REFUSE and CLOSE come alone.
pub(crate) mod piece {
    pub(crate) const HEAD: u32 = 1 << 0;
    pub(crate) const BODY: u32 = 1 << 1;
    pub(crate) const TRAILERS: u32 = 1 << 2;
    pub(crate) const END: u32 = 1 << 3;
    pub(crate) const RESET: u32 = 1 << 4;
    pub(crate) const REFUSE: u32 = 1 << 5;
    pub(crate) const CLOSE: u32 = 1 << 6;
    pub(crate) const TOGETHER: u32 = HEAD | BODY | TRAILERS | END;
}

/// One WIRE_PART.
pub(crate) fn part(
    out: &mut impl Writer,
    stream: u64,
    class: u32,
    bytes: &[u8],
) -> Result<(), Full> {
    let mut fixed = [0u8; 16];
    fixed[..8].copy_from_slice(&stream.to_le_bytes());
    fixed[8..12].copy_from_slice(&class.to_le_bytes());
    out.put_parts(WIRE_PART, &[&fixed, bytes])
}

/// One WIRE_SEALED: the engine writes the whole of sealed value `slot` (`len` bytes) here.
pub(crate) fn sealed(out: &mut impl Writer, stream: u64, slot: u32, len: u32) -> Result<(), Full> {
    let mut fixed = [0u8; 24];
    fixed[..8].copy_from_slice(&stream.to_le_bytes());
    fixed[8..12].copy_from_slice(&slot.to_le_bytes());
    fixed[16..20].copy_from_slice(&len.to_le_bytes());
    out.put_parts(WIRE_SEALED, &[&fixed])
}

/// The stream's one WIRE_END.
pub(crate) fn end(out: &mut impl Writer, stream: u64, how: u32, arg: u32) -> Result<(), Full> {
    let mut fixed = [0u8; 16];
    fixed[..8].copy_from_slice(&stream.to_le_bytes());
    fixed[8..12].copy_from_slice(&how.to_le_bytes());
    fixed[12..16].copy_from_slice(&arg.to_le_bytes());
    out.put_parts(WIRE_END, &[&fixed])
}

/// The SESSION record of a session that carries one stream: no multiplexing, no windows. The engine bounds
/// what it holds by not reading the socket, which is exact for one stream.
pub(crate) fn session(out: &mut impl Writer) -> Result<(), Full> {
    out.put_parts(SESSION, &[&[0u8; 16]])
}

/// TAKEN: `{ value: u32, _r: u32 }`, the one record of an `ingest` or `timer` answer that states how many bytes
/// of the call's input the session consumed (row 18).
const TAKEN: u16 = 0x0121;

/// Row 18: the answer's one TAKEN, the first record of an `ingest` or `timer` answer. `n` is the bytes of the
/// call's input the session consumed: what `Session::ingest` returns (the bytes it framed or holds to frame; never
/// bytes it will not frame, which core is left holding and closes on), 0 for a `timer`. An input longer than the
/// record can state fails the call whole (F_LIMIT), never a count that is not the true one.
pub(crate) fn taken(out: &mut impl Writer, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n)
        .map_err(|_| {
            Fail::failed_because(failed::F_LIMIT, "ws: an input longer than TAKEN can state")
        })?
        .to_le_bytes();
    out.put_parts(TAKEN, &[&value, &[0u8; 4]])
        .map_err(|_| Fail::failed(failed::F_LIMIT))
}
