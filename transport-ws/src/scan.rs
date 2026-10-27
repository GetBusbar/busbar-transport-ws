// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 6455 section 8.1 fail-fast UTF-8 and frame-header scanner over ingested bytes.

use tungstenite::protocol::frame::coding::CloseCode;

const FIN_BIT: u8 = 0x80;
const RSV_BITS: u8 = 0x70;
const OPCODE_BITS: u8 = 0x0f;
const MASK_BIT: u8 = 0x80;
const LENGTH_BITS: u8 = 0x7f;
const U16_LENGTH: u8 = 126;
const U64_LENGTH: u8 = 127;
const U64_SIGN_BIT: u64 = 1 << 63;

const OP_CONTINUATION: u8 = 0;
const OP_TEXT: u8 = 1;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

const MAX_CONTROL_LEN: u64 = 125;
const MAX_UTF8_TAIL: usize = 3;
const CLOSE_CODE_LEN: usize = 2;
const MIN_HEADER_LEN: usize = 2;
const MAX_HEADER_LEN: usize = 14;

/// Fail-fast RFC 6455 section 8.1 UTF-8 and extended-length scanner (Autobahn 6.4.3/6.4.4).
/// Fails earlier than tungstenite on invalid UTF-8, non-minimal/MSB-set lengths and every header that
/// breaks the protocol, because tungstenite judges most of them only once the whole payload is in.
#[derive(Default)]
pub(crate) struct TextScan {
    masked: bool,
    in_message: bool,
    head: [u8; MAX_HEADER_LEN],
    head_len: usize,
    left: u64,
    mask: Option<[u8; 4]>,
    at: usize,
    text: bool,
    in_text: bool,
    fin: bool,
    tail: [u8; MAX_UTF8_TAIL],
    tail_len: usize,
    pub(crate) bad: bool,
    pub(crate) protocol_error: bool,
    close: bool,
    close_code: [u8; CLOSE_CODE_LEN],
    pub(crate) bad_close: bool,
    off: bool,
    max: usize,
    message_len: u64,
    /// Trailing bytes past an oversized header; applied only on 1009 so 1002/1007 errors still surface.
    oversized_unjudged: Option<usize>,
    feed_limit: usize,
    unjudged: usize,
}

fn header_size(second: u8) -> usize {
    let extended = match second & LENGTH_BITS {
        U16_LENGTH => 2,
        U64_LENGTH => 8,
        _ => 0,
    };
    MIN_HEADER_LEN + extended + if second & MASK_BIT != 0 { 4 } else { 0 }
}

const SCAN_CHUNK: usize = 512;

impl TextScan {
    pub(crate) fn masked() -> Self {
        TextScan {
            masked: true,
            ..TextScan::default()
        }
    }

    pub(crate) fn set_max(&mut self, max: usize) {
        self.max = max;
    }

    /// Scan incoming bytes; defers final-frame UTF-8 validation to tungstenite when complete in one feed.
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) {
        let start_len = bytes.len();
        self.feed_limit = if self.off { 0 } else { start_len };
        self.oversized_unjudged = None;
        while !(self.bad || self.off) && !bytes.is_empty() {
            if self.left == 0 {
                let before_head_len = bytes.len();
                let was_split = self.head_len > 0;
                let head = if self.head_len == 0 && bytes.len() >= MIN_HEADER_LEN {
                    let need = header_size(bytes[1]);
                    let Some((head, rest)) = bytes.split_at_checked(need) else {
                        self.head[..bytes.len()].copy_from_slice(bytes);
                        self.head_len = bytes.len();
                        break;
                    };
                    bytes = rest;
                    head
                } else {
                    let need = if self.head_len < MIN_HEADER_LEN {
                        MIN_HEADER_LEN
                    } else {
                        header_size(self.head[1])
                    };
                    let take = (need - self.head_len).min(bytes.len());
                    self.head[self.head_len..self.head_len + take].copy_from_slice(&bytes[..take]);
                    self.head_len += take;
                    bytes = &bytes[take..];
                    if self.head_len < MIN_HEADER_LEN || self.head_len < header_size(self.head[1]) {
                        continue;
                    }
                    let len = self.head_len;
                    self.head_len = 0;
                    &self.head[..len]
                };
                let (first, second) = (head[0], head[1]);
                let fin = first & FIN_BIT != 0;
                let rsv = first & RSV_BITS != 0;
                let opcode = first & OPCODE_BITS;
                let masked = second & MASK_BIT != 0;
                let (len, mask_at, bad_length) = match second & LENGTH_BITS {
                    U16_LENGTH => {
                        let len = u64::from(u16::from_be_bytes([head[2], head[3]]));
                        (len, 4, len < u64::from(U16_LENGTH))
                    }
                    U64_LENGTH => {
                        let mut l = [0_u8; 8];
                        l.copy_from_slice(&head[2..10]);
                        let len = u64::from_be_bytes(l);
                        (
                            len,
                            10,
                            len <= u64::from(u16::MAX) || (len & U64_SIGN_BIT) != 0,
                        )
                    }
                    l => (u64::from(l), 2, false),
                };
                if bad_length {
                    self.protocol_error = true;
                    self.off = true;
                    self.feed_limit = if was_split {
                        0
                    } else {
                        start_len - before_head_len
                    };
                    continue;
                }
                let breaks = rsv
                    || masked != self.masked
                    || match opcode {
                        OP_CONTINUATION => !self.in_message,
                        OP_TEXT | OP_BINARY => self.in_message,
                        OP_CLOSE | OP_PING | OP_PONG => !fin || len > MAX_CONTROL_LEN,
                        _ => true,
                    };
                if breaks {
                    // The header stays in the feed: a length over the ceiling still fails with 1009.
                    self.protocol_error = true;
                    self.off = true;
                    self.feed_limit = start_len - bytes.len();
                    continue;
                }
                let data = opcode < OP_CLOSE;
                if data {
                    self.message_len = self.message_len.saturating_add(len);
                    if self.max > 0
                        && self.message_len > self.max as u64
                        && self.oversized_unjudged.is_none()
                    {
                        self.oversized_unjudged = Some(bytes.len());
                    }
                    self.in_message = !fin;
                    if fin {
                        self.message_len = 0;
                    }
                }
                match opcode {
                    OP_TEXT => self.in_text = true,
                    OP_CONTINUATION => {}
                    _ => self.in_text = self.in_text && !data,
                }
                self.text = self.in_text && data;
                self.close = opcode == OP_CLOSE;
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
                    for &byte in bytes[..n]
                        .iter()
                        .take(CLOSE_CODE_LEN.saturating_sub(self.at))
                    {
                        self.close_code[self.at] =
                            byte ^ self.mask.map_or(0, |mask| mask[self.at % 4]);
                        self.at += 1;
                    }
                    if self.at == CLOSE_CODE_LEN {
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
        self.unjudged = if self.protocol_error {
            start_len.saturating_sub(self.feed_limit)
        } else if self.bad || self.off {
            bytes.len()
        } else {
            0
        };
    }

    /// Trailing bytes of the last feed behind its verdict, never given to tungstenite.
    pub(crate) fn unjudged(&self) -> usize {
        self.unjudged
    }

    /// Whether a close frame or a break ended what this scanner reads.
    pub(crate) fn stopped(&self) -> bool {
        self.off || self.bad
    }

    pub(crate) fn oversized_unjudged(&self) -> usize {
        self.oversized_unjudged.unwrap_or(0)
    }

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

    fn read_text(&mut self, mut payload: &[u8]) {
        let mut buf = [0u8; SCAN_CHUNK + MAX_UTF8_TAIL];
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

fn key_at(mask: [u8; 4], at: usize) -> [u8; 4] {
    std::array::from_fn(|k| mask[(at + k) % 4])
}

fn key8(key: [u8; 4]) -> u64 {
    u64::from_ne_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ])
}

/// Leading masked ASCII prefix length in 8-byte words so mask alignment stays preserved.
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

pub(crate) fn unmask_into(dst: &mut [u8], src: &[u8], key: [u8; 4]) {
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
