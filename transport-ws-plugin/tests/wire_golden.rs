// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, offer, an accepted upgrade's begin, ingest of whole, fragmented, ping and close
//! frames, emit of messages and the close, timer, a dial's head and its far answer, EOF, refused begins, a refused
//! open) was recorded from the image before its port to the typed interface, and the image must answer exactly it.

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Step};

/// RFC 6455 section 1.3's example key.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

fn upgrade_head() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/echo").unwrap();
    r.put_text(tag::H_AUTHORITY, "svc.test").unwrap();
    for (name, value) in [
        ("host", "svc.test"),
        ("upgrade", "websocket"),
        ("connection", "keep-alive, Upgrade"),
        ("sec-websocket-key", KEY),
        ("sec-websocket-version", "13"),
        ("sec-websocket-protocol", "chat"),
    ] {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    r.put_pair(tag::PAIR, "sec-websocket-protocol", b"chat")
        .unwrap();
    r.as_bytes().to_vec()
}

fn dial_head() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/feed").unwrap();
    r.put_text(tag::H_AUTHORITY, "up.test").unwrap();
    r.put_text(tag::H_SCHEME, "ws").unwrap();
    r.put_pair(tag::PAIR, "x-req", b"1").unwrap();
    r.as_bytes().to_vec()
}

/// A masked client frame.
fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut f = vec![(u8::from(fin) << 7) | opcode, 0x80 | payload.len() as u8];
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(k, b)| b ^ mask[k % 4]));
    f
}

fn conn<'a>(role: u32, flags: u32, head: &'a [u8], leftover: &'a [u8]) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags,
        alpn: Str::new("http/1.1"),
        sni: Str::new("svc.test"),
        peer: Str::new("192.0.2.9:50000"),
        local: Str::new("192.0.2.1:443"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::new(leftover),
        head: Bytes::new(head),
        local_fingerprint: Str::EMPTY,
        mono_ns: 1_000_000_000,
    }
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_transport_ws::PLUGIN;
    let up = upgrade_head();
    let dial = dial_head();
    let early = frame(true, 1, b"early");
    let mut burst = frame(true, 1, b"hello");
    burst.extend(frame(false, 1, b"he"));
    burst.extend(frame(true, 0, b"llo"));
    burst.extend(frame(true, 9, b"pi"));
    burst.extend(frame(true, 2, &[1, 2, 3]));
    let partial = frame(true, 1, b"split")[..4].to_vec();
    let close = frame(true, 8, &1000u16.to_be_bytes());
    let answer = b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: x\r\n\r\n";
    let text = tp::MSG_TEXT | tp::MSG_FIN;
    let steps = [
        Step::Offer(tp::ROLE_SERVER),
        Step::Offer(tp::ROLE_CLIENT),
        Step::Offer(9),
        Step::Begin(conn(tp::ROLE_SERVER, tp::CONN_UPGRADED, &up, &early)),
        Step::Ingest(&burst),
        Step::Ingest(&partial),
        Step::Emit {
            stream: 1,
            pieces: tp::E_BODY,
            arg: text,
            credit: 0,
            parts: &[b"reply"],
        },
        Step::Emit {
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY,
            credit: 0,
            parts: &[&[9; 3]],
        },
        Step::Emit {
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY | tp::MSG_FIN,
            credit: 0,
            parts: &[b"end"],
        },
        Step::Timer,
        Step::Ingest(&close),
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            credit: 0,
            parts: &[],
        },
        Step::Drop,
        Step::Begin(conn(tp::ROLE_SERVER, tp::CONN_UPGRADED, &up, b"")),
        Step::Emit {
            stream: 1,
            pieces: tp::E_REFUSE,
            arg: 503 | tp::E_REFUSE_HEAD_SENT,
            credit: 0,
            parts: &[b"busy"],
        },
        Step::Begin(conn(tp::ROLE_SERVER, tp::CONN_UPGRADED, &up, b"")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_REVOKED,
            credit: 0,
            parts: &[],
        },
        Step::Begin(conn(tp::ROLE_SERVER, tp::CONN_UPGRADED, &up, b"")),
        Step::Ingest(b""),
        Step::Begin(conn(tp::ROLE_CLIENT, 0, b"", b"")),
        Step::Emit {
            stream: 0,
            pieces: tp::E_HEAD,
            arg: 0,
            credit: 0,
            parts: &[&dial],
        },
        Step::Ingest(answer),
        Step::Begin(conn(tp::ROLE_SERVER, 0, b"", b"")),
        Step::Begin(conn(tp::ROLE_DATAGRAM, 0, b"", b"")),
    ];
    let mut wire = transport(plugin, b"{}", &steps);
    wire += &transport(plugin, br#"{"bogus":1}"#, &[]);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
