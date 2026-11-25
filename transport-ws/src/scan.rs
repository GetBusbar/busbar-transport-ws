// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The text scan: RFC 6455 section 8.1's fail-fast UTF-8 judgement over the bytes a session ingests, and the
//! word-at-a-time unmasking helpers it runs on. Pure: no host, no I/O.

use tungstenite::protocol::frame::coding::CloseCode;

const MASK_BIT: u8 = 0x80;
const LENGTH_BITS: u8 = 0x7f;
const U16_LENGTH: u8 = 126;
const U64_LENGTH: u8 = 127;

/// RFC 6455 section 8.1 fails a text message at its first invalid UTF-8 byte, mid-frame (Autobahn
/// 6.4.3, 6.4.4). The protocol library judges a frame only as it completes, so this reads the bytes
/// the session ingests: frame headers parsed here as the library parses them, text payload bytes through
/// `Utf8Error::error_len` (`None` = an incomplete tail, carried to the next bytes; `Some` = invalid).
/// It only ever fails EARLIER than the library would; anything it cannot follow switches it off and
/// the library alone judges. A frame whose header already breaks the protocol (RFC 6455 sections
/// 5.1 to 5.5: masked the wrong way for its side, a reserved bit with no extension, a reserved
/// opcode, a fragment out of order, a fragmented or oversized control frame) is the library's to
/// fail with 1002 as it completes, so the scan switches off at its header and never judges it.
#[derive(Default)]
pub(crate) struct TextScan {
    /// The peer's frames are masked: it is the client (RFC 6455 section 5.3).
    masked: bool,
    /// A fragmented message is under way: the next data frame must continue it.
    in_message: bool,
    /// Header bytes of the frame being read (at most 14), and how many.
    head: [u8; 14],
    head_len: usize,
    /// The payload bytes still to come, the mask, and the next payload byte's index.
    left: u64,
    mask: Option<[u8; 4]>,
    at: usize,
    /// Whether the current frame's payload is text (and its message is).
    text: bool,
    /// Whether the current message (across fragments) is text, and the frame is its last.
    in_text: bool,
    fin: bool,
    /// The incomplete UTF-8 sequence ending the text read so far (at most 3 bytes), and its length.
    tail: [u8; 3],
    tail_len: usize,
    /// An invalid byte was read.
    pub(crate) bad: bool,
    close: bool,
    close_code: [u8; 2],
    pub(crate) bad_close: bool,
    /// Switched off: a header the scan cannot follow, or the peer's Close.
    off: bool,
    /// Bytes of the last `feed` the scan stopped before: it stopped at an invalid byte, a header that breaks the
    /// protocol or the end of a Close frame, and the library frames none of what lies past that point.
    unjudged: usize,
}

/// The size of a frame header whose second byte is `second` (RFC 6455 section 5.2): the first two
/// bytes, the extended payload length (`126`: 2 bytes, `127`: 8), and the masking key if set.
fn header_size(second: u8) -> usize {
    let extended = match second & LENGTH_BITS {
        U16_LENGTH => 2,
        U64_LENGTH => 8,
        _ => 0,
    };
    2 + extended + if second & MASK_BIT != 0 { 4 } else { 0 }
}

/// The bytes a text payload is judged in at once: unmasked into the stack, after the carried tail.
const SCAN_CHUNK: usize = 512;

impl TextScan {
    /// A scan of a client's frames, which arrive masked (the session of an accepted upgrade).
    pub(crate) fn masked() -> Self {
        TextScan {
            masked: true,
            ..TextScan::default()
        }
    }

    /// Read `bytes`, the next the session ingests. A frame header is gathered whole (its size is
    /// known from its first two bytes) and read here, as the protocol library's parser reads it,
    /// without that parser's per-call trace records.
    ///
    /// Defer validation of a completed text message to the library. Judge non-final fragments
    /// and incomplete final frames as they arrive.
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) {
        while !(self.bad || self.off) && !bytes.is_empty() {
            if self.left == 0 {
                let head = if self.head_len == 0 && bytes.len() >= 2 {
                    let need = header_size(bytes[1]);
                    let Some((head, rest)) = bytes.split_at_checked(need) else {
                        self.head[..bytes.len()].copy_from_slice(bytes);
                        self.head_len = bytes.len();
                        break;
                    };
                    bytes = rest;
                    head
                } else {
                    let need = if self.head_len < 2 {
                        2
                    } else {
                        header_size(self.head[1])
                    };
                    let take = (need - self.head_len).min(bytes.len());
                    self.head[self.head_len..self.head_len + take].copy_from_slice(&bytes[..take]);
                    self.head_len += take;
                    bytes = &bytes[take..];
                    if self.head_len < 2 || self.head_len < header_size(self.head[1]) {
                        continue;
                    }
                    let len = self.head_len;
                    self.head_len = 0;
                    &self.head[..len]
                };
                let (first, second) = (head[0], head[1]);
                let fin = first & 0x80 != 0;
                let rsv = first & 0x70 != 0;
                let opcode = first & 0x0f;
                let masked = second & MASK_BIT != 0;
                let (len, mask_at) = match second & LENGTH_BITS {
                    U16_LENGTH => (u64::from(u16::from_be_bytes([head[2], head[3]])), 4),
                    U64_LENGTH => {
                        let mut l = [0_u8; 8];
                        l.copy_from_slice(&head[2..10]);
                        (u64::from_be_bytes(l), 10)
                    }
                    l => (u64::from(l), 2),
                };
                // Opcodes: 0 continuation, 1 text, 2 binary, 8 close, 9 ping, 10 pong; any other
                // is reserved, and breaks the protocol.
                let breaks = rsv
                    || masked != self.masked
                    || match opcode {
                        0 => !self.in_message,
                        1 | 2 => self.in_message,
                        8..=10 => !fin || len > 125,
                        _ => true,
                    };
                if breaks {
                    self.off = true;
                    continue;
                }
                let data = opcode < 8;
                if data {
                    self.in_message = !fin;
                }
                match opcode {
                    1 => self.in_text = true,
                    0 => {}
                    _ => self.in_text = self.in_text && !data,
                }
                self.text = self.in_text && data;
                self.close = opcode == 8;
                self.fin = fin;
                self.left = len;
                self.mask = masked.then(|| {
                    let mut m = [0_u8; 4];
                    m.copy_from_slice(&head[mask_at..mask_at + 4]);
                    m
                });
                self.at = 0;
            } else {
                let n = usize::try_from(self.left)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len());
                if self.text {
                    if self.fin && n as u64 == self.left {
                        self.tail_len = 0;
                    } else {
                        self.read_text(&bytes[..n]);
                    }
                } else if self.close {
                    for &byte in bytes[..n].iter().take(2usize.saturating_sub(self.at)) {
                        self.close_code[self.at] =
                            byte ^ self.mask.map_or(0, |mask| mask[self.at % 4]);
                        self.at += 1;
                    }
                    if self.at == 2 {
                        self.bad_close =
                            !CloseCode::from(u16::from_be_bytes(self.close_code)).is_allowed();
                    }
                }
                self.left -= n as u64;
                bytes = &bytes[n..];
            }

            if self.left == 0 && self.text && self.fin {
                self.bad |= self.tail_len != 0;
                self.in_text = false;
            }
            if self.left == 0 && self.close {
                self.off = true;
            }
        }
        self.unjudged = if self.bad || self.off { bytes.len() } else { 0 };
    }

    /// How many bytes of the last `feed` lie past the point where the scan stopped: bytes the machine will never
    /// frame (past an invalid byte, a protocol break or a Close frame).
    pub(crate) fn unjudged(&self) -> usize {
        self.unjudged
    }

    /// Judge `bytes` (UTF-8 so far) after the incomplete tail: `false` at an invalid byte, else the
    /// incomplete sequence ending them becomes the tail.
    fn judge(&mut self, bytes: &[u8]) -> bool {
        match std::str::from_utf8(bytes) {
            Ok(_) => self.tail_len = 0,
            Err(e) if e.error_len().is_none() => {
                let at = e.valid_up_to();
                self.tail_len = bytes.len() - at;
                self.tail[..self.tail_len].copy_from_slice(&bytes[at..]);
            }
            Err(_) => {
                self.bad = true;
                return false;
            }
        }
        true
    }

    /// Judge `payload` (masked as the frame is) after the incomplete tail: an unmasked payload
    /// with no tail in place; a masked one's ASCII run (eight bytes at a time, unmasked in a
    /// register) skipped where no tail is carried; any other unmasked into stack-sized chunks.
    fn read_text(&mut self, mut payload: &[u8]) {
        let mut buf = [0u8; SCAN_CHUNK + 3];
        while !payload.is_empty() {
            if self.tail_len == 0 {
                let Some(mask) = self.mask else {
                    self.at += payload.len();
                    self.judge(payload);
                    return;
                };
                let ascii = ascii_run(payload, key_at(mask, self.at));
                self.at += ascii;
                payload = &payload[ascii..];
                if payload.is_empty() {
                    return;
                }
            }
            let n = payload.len().min(SCAN_CHUNK);
            let t = self.tail_len;
            buf[..t].copy_from_slice(&self.tail[..t]);
            match self.mask {
                Some(mask) => unmask_into(&mut buf[t..t + n], &payload[..n], key_at(mask, self.at)),
                None => buf[t..t + n].copy_from_slice(&payload[..n]),
            }
            self.at += n;
            if !self.judge(&buf[..t + n]) {
                return;
            }
            payload = &payload[n..];
        }
    }
}

/// The masking key as it lines up with the payload byte at index `at` (RFC 6455 section 5.3).
fn key_at(mask: [u8; 4], at: usize) -> [u8; 4] {
    std::array::from_fn(|k| mask[(at + k) % 4])
}

/// The key, lined up at a payload byte, repeated over eight bytes.
fn key8(key: [u8; 4]) -> u64 {
    u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ])
}

/// How many leading bytes of `masked`, unmasked under `key` (lined up at its first byte), are
/// ASCII, counted in whole eight-byte words (so the key stays lined up past them).
fn ascii_run(masked: &[u8], key: [u8; 4]) -> usize {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let k = key8(key);
    let (words, _) = masked.as_chunks::<8>();
    words
        .iter()
        .position(|word| (u64::from_ne_bytes(*word) ^ k) & HIGH != 0)
        .unwrap_or(words.len())
        * 8
}

/// `dst` = `src` unmasked under `key` (lined up at its first byte), a word at a time.
fn unmask_into(dst: &mut [u8], src: &[u8], key: [u8; 4]) {
    let k = key8(key);
    let (d, d_rest) = dst.as_chunks_mut::<8>();
    let (s, s_rest) = src.as_chunks::<8>();
    for (d, s) in d.iter_mut().zip(s) {
        *d = (u64::from_ne_bytes(*s) ^ k).to_ne_bytes();
    }
    for (i, (d, s)) in d_rest.iter_mut().zip(s_rest).enumerate() {
        *d = s ^ key[i & 3];
    }
}
