// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOT PATHS ANSWER AS THEY DID. The text scan that judges a text message at its first invalid byte now
//! gathers each frame header whole and reads it itself (no per-byte call into the protocol
//! library's parser, which writes trace records on every call), and judges text in larger chunks,
//! in place where the payload is unmasked. The scan it replaced is kept here as the oracle, and
//! both read the same byte streams, in every chop, to the same state after every call.

use super::*;

impl TextScan {
    fn feed_old(&mut self, mut bytes: &[u8]) {
        use tungstenite::protocol::frame::coding::{Control, Data, OpCode};
        use tungstenite::protocol::frame::FrameHeader;
        while !(self.bad || self.off) && !bytes.is_empty() {
            if self.left == 0 {
                self.head[self.head_len] = bytes[0];
                self.head_len += 1;
                bytes = &bytes[1..];
                match FrameHeader::parse(&mut std::io::Cursor::new(&self.head[..self.head_len])) {
                    Ok(None) => continue,
                    Ok(Some((header, len))) => {
                        let breaks = header.rsv1
                            || header.rsv2
                            || header.rsv3
                            || header.mask.is_some() != self.masked
                            || match header.opcode {
                                OpCode::Data(Data::Continue) => !self.in_message,
                                OpCode::Data(Data::Text | Data::Binary) => self.in_message,
                                OpCode::Control(Control::Ping | Control::Pong | Control::Close) => {
                                    !header.is_final || len > 125
                                }
                                OpCode::Data(Data::Reserved(_)) | OpCode::Control(_) => true,
                            };
                        if breaks {
                            self.off = true;
                            continue;
                        }
                        if matches!(header.opcode, OpCode::Data(_)) {
                            self.in_message = !header.is_final;
                        }

                        match header.opcode {
                            OpCode::Data(Data::Text) => self.in_text = true,
                            OpCode::Data(Data::Continue) => {}
                            _ => {
                                self.in_text =
                                    self.in_text && !matches!(header.opcode, OpCode::Data(_))
                            }
                        }
                        self.text = self.in_text && matches!(header.opcode, OpCode::Data(_));
                        self.close = matches!(header.opcode, OpCode::Control(Control::Close));
                        self.fin = header.is_final;
                        self.left = len;
                        self.mask = header.mask;
                        self.at = 0;
                        self.head_len = 0;
                    }
                    Err(_) => self.off = true,
                }
            } else {
                let n = usize::try_from(self.left)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len());
                if self.text {
                    self.read_text_old(&bytes[..n]);
                } else if self.close {
                    for &byte in bytes[..n].iter().take(2usize.saturating_sub(self.at)) {
                        self.close_code[self.at] =
                            byte ^ self.mask.map_or(0, |mask| mask[self.at % 4]);
                        self.at += 1;
                    }
                    if self.at == 2 {
                        self.bad_close =
                            !CloseCode::from(u16::from_be_bytes(self.close_code)).is_allowed();
                        self.off = true;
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
    }

    /// Judge `payload` (masked as the frame is) after the incomplete tail, in stack-sized chunks.
    fn read_text_old(&mut self, payload: &[u8]) {
        for chunk in payload.chunks(64) {
            let mut buf = [0u8; 67];
            buf[..self.tail_len].copy_from_slice(&self.tail[..self.tail_len]);
            let mut n = self.tail_len;
            for (k, b) in chunk.iter().enumerate() {
                buf[n] = self.mask.map_or(*b, |m| b ^ m[(self.at + k) % 4]);
                n += 1;
            }
            self.at += chunk.len();
            match std::str::from_utf8(&buf[..n]) {
                Ok(_) => self.tail_len = 0,
                Err(e) if e.error_len().is_none() => {
                    self.tail_len = n - e.valid_up_to();
                    self.tail[..self.tail_len].copy_from_slice(&buf[e.valid_up_to()..n]);
                }
                Err(_) => {
                    self.bad = true;
                    return;
                }
            }
        }
    }
}

/// A small deterministic generator (xorshift64*), so the corpus is the same every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// UTF-8 text, sometimes broken: multi-byte sequences, truncated ones, stray continuation bytes
/// and bytes that never appear in UTF-8.
fn text(rng: &mut Rng, n: usize) -> Vec<u8> {
    let pieces: [&[u8]; 10] = [
        b"a",
        b"{\"k\":1}",
        b"the quick brown fox jumps ",
        "\u{e9}".as_bytes(),
        "\u{2713}".as_bytes(),
        "\u{1f600}".as_bytes(),
        b"\xe2\x9c",
        b"\x80",
        b"\xff",
        b"\xf0\x9f",
    ];
    let broken = rng.below(4) == 0;
    let mut out = Vec::with_capacity(n + 4);
    while out.len() < n {
        let k = if broken { rng.below(10) } else { rng.below(6) };
        out.extend_from_slice(pieces[k as usize]);
    }
    out
}

/// One frame: random flags and opcode (reserved ones too), masked or not, any length form.
fn frame(rng: &mut Rng, masked: bool) -> Vec<u8> {
    let opcode = match rng.below(12) {
        0..=2 => 1,
        3 | 4 => 0,
        5 | 6 => 2,
        7 => 8,
        8 => 9,
        9 => 10,
        10 => 3 + rng.below(5) as u8,
        _ => 11 + rng.below(5) as u8,
    };
    let fin = rng.below(3) != 0;
    let rsv = if rng.below(20) == 0 { 0x40 } else { 0 };
    let masked = if rng.below(25) == 0 { !masked } else { masked };
    let payload = match opcode {
        8 => {
            let code = [
                1000_u16, 1001, 1002, 1005, 1006, 1015, 3000, 4999, 999, 2000,
            ][rng.below(10) as usize];
            let mut p = code.to_be_bytes().to_vec();
            p.extend_from_slice(b"bye");
            p.truncate(rng.below(6) as usize);
            p
        }
        _ => {
            let n = match rng.below(6) {
                0 => rng.below(4),
                1 | 2 => rng.below(126),
                3 | 4 => 126 + rng.below(2000),
                _ => 65536 + rng.below(3000),
            } as usize;
            if opcode == 2 {
                (0..n).map(|_| rng.next() as u8).collect()
            } else {
                text(rng, n)
            }
        }
    };
    let mut f = vec![(u8::from(fin) << 7) | rsv | opcode];
    let m = if masked { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => f.push(m | n as u8),
        n if n <= 0xffff => {
            f.push(m | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(m | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    let key = (rng.next() as u32).to_be_bytes();
    if masked {
        f.extend_from_slice(&key);
        f.extend(payload.iter().enumerate().map(|(k, b)| b ^ key[k % 4]));
    } else {
        f.extend_from_slice(&payload);
    }
    f
}

/// The scan's state as it matters: the carried tail's bytes past its length are dead, and so are
/// the payload index and the tail once a byte was judged invalid (a judged scan never reads again,
/// and where in its chunks it was when it judged is no part of the verdict).
fn live(scan: &TextScan) -> TextScan {
    let mut s = scan.clone();
    s.tail[s.tail_len..].fill(0);
    if s.bad {
        s.at = 0;
        s.tail = [0; 3];
        s.tail_len = 0;
    }
    s
}

#[test]
fn the_scan_reads_every_stream_in_every_chop_as_the_oracle_does() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..2000 {
        let masked = round % 2 == 0;
        let mut stream = Vec::new();
        for _ in 0..1 + rng.below(6) {
            stream.extend(frame(&mut rng, masked));
        }
        let mut new = TextScan {
            masked,
            ..TextScan::default()
        };
        let mut old = new.clone();
        let mut at = 0;
        while at < stream.len() {
            let n = match rng.below(4) {
                0 => 1,
                1 => 1 + rng.below(16) as usize,
                2 => 1 + rng.below(700) as usize,
                _ => stream.len(),
            }
            .min(stream.len() - at);
            new.feed(&stream[at..at + n], false);
            old.feed_old(&stream[at..at + n]);
            assert_eq!(
                live(&new),
                live(&old),
                "round {round}: after {} of {} bytes",
                at + n,
                stream.len()
            );
            at += n;
        }
    }
}

#[test]
fn a_valid_text_split_anywhere_is_judged_valid_and_an_invalid_byte_anywhere_is_caught() {
    let message = "plain \u{e9}\u{2713}\u{1f600} more".repeat(80).into_bytes();
    for masked in [false, true] {
        for bad_at in [
            None,
            Some(0),
            Some(7),
            Some(511),
            Some(512),
            Some(513),
            Some(message.len() - 1),
        ] {
            let mut payload = message.clone();
            if let Some(at) = bad_at {
                payload[at] = 0xff;
            }
            let mut f = vec![0x81, if masked { 0x80 | 126 } else { 126 }];
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let key = [0x37, 0xfa, 0x21, 0x3d];
            if masked {
                f.extend_from_slice(&key);
                f.extend(payload.iter().enumerate().map(|(k, b)| b ^ key[k % 4]));
            } else {
                f.extend_from_slice(&payload);
            }
            for chop in [1, 3, 64, 500, 513, f.len()] {
                let mut scan = TextScan {
                    masked,
                    ..TextScan::default()
                };
                for part in f.chunks(chop) {
                    scan.feed(part, false);
                }
                assert_eq!(
                    scan.bad,
                    bad_at.is_some(),
                    "masked {masked} bad {bad_at:?} chop {chop}"
                );
                assert!(scan.bad || (scan.tail_len == 0 && scan.left == 0));
            }
        }
    }
}

/// A text message's last frame wholly in one call is left to the library, which judges the whole
/// message in that same call: the scan does not judge it (and does not carry a tail out of it),
/// while the same frame cut short is judged at once.
#[test]
fn a_last_frame_read_now_is_left_to_the_library_and_a_cut_one_is_judged() {
    let mut bad = b"abc\xff".to_vec();
    bad.extend_from_slice(b"def");
    let frame = [&[0x81, bad.len() as u8][..], &bad].concat();
    let mut scan = TextScan::default();
    scan.feed(&frame, true);
    assert!(!scan.bad && scan.tail_len == 0 && scan.left == 0 && !scan.in_text);
    let mut scan = TextScan::default();
    scan.feed(&frame[..6], true);
    assert!(
        scan.bad,
        "the invalid byte arrived and the frame is not whole: judged now"
    );
    let mut fragment = TextScan::default();
    fragment.feed(&[&[0x01, bad.len() as u8][..], &bad].concat(), true);
    assert!(fragment.bad, "a non-final fragment is judged as it arrives");
}

/// The request URL and the located authority, written without a formatter, are the formatter's
/// text for every host form and port edge.
#[test]
fn the_request_url_and_authority_are_the_formatted_text() {
    fn old_authority_host(host: &str) -> String {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        }
    }
    for target in [
        "ws://svc.test/stream",
        "wss://svc.test:443/a?b=c",
        "ws://svc.test:0/",
        "ws://svc.test:9/x",
        "ws://svc.test:65535",
        "WSS://Svc.Test:8443/Path",
        "ws://[::1]:8080/echo",
        "wss://[2001:db8::7]/",
        "ws://127.0.0.1:10000/q",
    ] {
        let (secure, host, port, path) = split_ws_url(target).expect("a ws URL");
        let spelled = busbar_contract::net::parse_url(target).unwrap().port;
        let old_url = format!(
            "{}://{}{}{path}",
            if secure { "wss" } else { "ws" },
            old_authority_host(&host),
            spelled.map(|p| format!(":{p}")).unwrap_or_default()
        );
        let mut wire = Vec::new();
        request_url(target, &mut wire).unwrap();
        assert_eq!(String::from_utf8(wire).unwrap(), old_url, "{target}");
        let located = WsFramer::default().locate(target).unwrap();
        assert_eq!(located.host, host, "{target}");
        assert_eq!(located.port, port, "{target}");
    }
    for target in ["http://svc.test/", "ws://user:pw@svc.test/", "ws//svc"] {
        assert!(request_url(target, &mut Vec::new()).is_err(), "{target}");
    }
}

/// Which fields ride the upgrade, read without a lower-cased copy, is what the copy answered.
#[test]
fn which_fields_ride_the_upgrade_is_unchanged() {
    fn old(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        ![
            "host",
            "connection",
            "upgrade",
            "content-length",
            "transfer-encoding",
        ]
        .contains(&lower.as_str())
            && (lower == SUBPROTOCOL || !lower.starts_with("sec-websocket-"))
    }
    for name in [
        "host",
        "HOST",
        "Connection",
        "upgrade",
        "Content-Length",
        "transfer-encoding",
        "Sec-WebSocket-Protocol",
        "sec-websocket-key",
        "SEC-WEBSOCKET-EXTENSIONS",
        "sec-websocket-",
        "sec-websocket",
        "sec-websocketx",
        "x-sec-websocket-key",
        "authorization",
        "Cookie",
        "",
        "h\u{f6}st",
        "sec-websocket-\u{e9}",
        "Sec-WebSocket-Protocol2",
    ] {
        assert_eq!(rides_upgrade(name), old(name), "{name:?}");
    }
}
