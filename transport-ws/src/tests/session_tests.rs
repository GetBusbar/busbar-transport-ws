// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::codec::base64_decode;
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::transport::{
    CR_DRAIN, CR_NORMAL, CR_REVOKED, CR_TIMEOUT, E_REFUSE_HEAD_SENT, MSG_BINARY, MSG_FIN, MSG_TEXT,
    RESET_STALLED,
};

use super::*;

const E_HEAD: u32 = piece::HEAD;
const E_BODY: u32 = piece::BODY;
const E_END: u32 = piece::END;
const E_REFUSE: u32 = piece::REFUSE;
const E_CLOSE: u32 = piece::CLOSE;
use crate::handshake::tests::{good, head, ACCEPT, KEY};

struct Example;

impl Crypto for Example {
    fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail> {
        assert_eq!(
            data,
            b"dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11".as_slice(),
            "only the RFC 6455 section 1.3 example key and GUID are hashed"
        );
        Ok(base64_decode(ACCEPT.as_bytes())
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap())
    }
    fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail> {
        Ok(base64_decode(KEY.as_bytes())
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap())
    }
    fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail> {
        for (at, byte) in buf.iter_mut().enumerate() {
            *byte = 0xa0 + (at % 16) as u8;
        }
        Ok(())
    }
}

fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut f = vec![(u8::from(fin) << 7) | opcode];
    match payload.len() {
        n if n < 126 => f.push(0x80 | n as u8),
        n if n <= 0xffff => {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(k, b)| b ^ mask[k % 4]));
    f
}

fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x80 | opcode, payload.len() as u8];
    f.extend_from_slice(payload);
    f
}

fn accepted(max: usize) -> Session {
    let mut s =
        Session::accept(&Example, Head::of(&head(&good(), &[])), b"", max).expect("accepts");
    let first = s.take();
    assert!(matches!(first.as_slice(), [Item::Write(w)] if w.starts_with(b"HTTP/1.1 101 ")));
    s
}

/// Close code from a server close frame.
fn close_code(items: &[Item]) -> Option<u16> {
    items.iter().find_map(|item| match item {
        Item::Write(w) if w.len() >= 4 && w[0] & 0x0f == 0x8 => {
            Some(u16::from_be_bytes([w[2], w[3]]))
        }
        _ => None,
    })
}

#[test]
fn an_upgrade_is_answered_with_the_101_and_the_supplied_lines() {
    let mut lines = good();
    lines.push(("sec-websocket-protocol", "chat"));
    let bytes = head(&lines, &[("sec-websocket-protocol", "chat")]);
    let mut s = Session::accept(&Example, Head::of(&bytes), b"", 0).unwrap();
    let items = s.take();
    let [Item::Write(wire)] = items.as_slice() else {
        panic!("one write: {items:?}")
    };
    let text = String::from_utf8(wire.clone()).unwrap();
    assert!(text.contains(&format!("sec-websocket-accept: {ACCEPT}\r\n")));
    assert!(text.contains("sec-websocket-protocol: chat\r\n") && text.ends_with("\r\n\r\n"));
}

#[test]
fn a_bad_upgrade_is_refused_before_any_write() {
    let mut lines = good();
    lines.retain(|(n, _)| *n != "sec-websocket-version");
    let fail = Session::accept(&Example, Head::of(&head(&lines, &[])), b"", 0).unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
}

#[test]
fn a_committed_extension_selection_is_refused_before_the_101() {
    let mut lines = good();
    lines.push(("sec-websocket-extensions", "permessage-deflate"));
    for name in ["sec-websocket-extensions", "Sec-WebSocket-Extensions"] {
        let bytes = head(&lines, &[(name, "permessage-deflate")]);
        let fail = Session::accept(&Example, Head::of(&bytes), b"", 0).unwrap_err();
        assert_eq!(fail.code(), refused::R_INVALID, "selected header {name}");
    }
}

#[test]
fn an_upgrade_with_an_extension_offer_is_answered_without_extensions() {
    let mut lines = good();
    lines.push(("Sec-WebSocket-Extensions", "permessage-deflate"));
    let mut s = Session::accept(&Example, Head::of(&head(&lines, &[])), b"", 0).unwrap();
    let items = s.take();
    let [Item::Write(wire)] = items.as_slice() else {
        panic!("one write: {items:?}")
    };
    let response = busbar_plugin_sdk::http1::read_response_head(wire, 0)
        .unwrap()
        .unwrap();
    assert_eq!(response.status, 101);
    handshake::check_switch(&response, ACCEPT.as_bytes(), &[] as &[&str]).unwrap();
}

#[test]
fn bytes_that_rode_in_with_the_head_are_the_first_message() {
    let mut s = Session::accept(
        &Example,
        Head::of(&head(&good(), &[])),
        &frame(true, 1, b"hi"),
        0,
    )
    .unwrap();
    let items = s.take();
    assert!(matches!(&items[0], Item::Write(_)));
    assert_eq!(
        items[1],
        Item::Body {
            flags: MSG_TEXT | MSG_FIN,
            bytes: Bytes::from_static(b"hi")
        }
    );
}

#[test]
fn text_and_binary_messages_keep_their_kind() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 1, b"hello")).unwrap();
    s.ingest(&Example, &frame(true, 2, &[0, 1, 2])).unwrap();
    assert_eq!(
        s.take(),
        [
            Item::Body {
                flags: MSG_TEXT | MSG_FIN,
                bytes: Bytes::from_static(b"hello")
            },
            Item::Body {
                flags: MSG_BINARY | MSG_FIN,
                bytes: Bytes::from_static(&[0, 1, 2])
            },
        ]
    );
}

#[test]
fn a_fragmented_message_arrives_whole_and_a_ping_between_is_answered() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(false, 1, b"ab")).unwrap();
    s.ingest(&Example, &frame(true, 9, b"?")).unwrap();
    s.ingest(&Example, &frame(true, 0, b"cd")).unwrap();
    let items = s.take();
    assert_eq!(items[0], Item::Write(server_frame(10, b"?")), "the pong");
    assert_eq!(
        items[1],
        Item::Body {
            flags: MSG_TEXT | MSG_FIN,
            bytes: Bytes::from_static(b"abcd")
        }
    );
}

#[test]
fn a_message_over_the_ceiling_ends_the_stream_failed_with_1009() {
    let mut s = accepted(8);
    s.ingest(&Example, &frame(true, 2, &[7; 9])).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1009));
    assert!(items.contains(&Item::Reset(1009)));
    assert_eq!(items.last(), Some(&Item::Close { abort: false }));
}

#[test]
fn text_that_turns_invalid_fails_at_the_bad_byte_with_1007() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(false, 1, b"ok\xff")).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1007));
    assert!(items.contains(&Item::Reset(1007)));
    assert!(!items.iter().any(|i| matches!(i, Item::Body { .. })));
}

#[test]
fn a_code_point_split_across_fragments_is_accepted() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(false, 1, b"\xe2\x82")).unwrap();
    s.ingest(&Example, &frame(true, 0, b"\xac")).unwrap();
    assert_eq!(
        s.take(),
        [Item::Body {
            flags: MSG_TEXT | MSG_FIN,
            bytes: Bytes::from_static("\u{20ac}".as_bytes())
        }]
    );
}

#[test]
fn the_peers_close_ends_the_stream_cleanly_and_is_echoed() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 8, &[0x03, 0xe8])).unwrap();
    let items = s.take();
    assert_eq!(
        close_code(&items),
        Some(1000),
        "the close is echoed with its code"
    );
    assert_eq!(
        &items[items.len() - 2..],
        [Item::End, Item::Close { abort: false }]
    );
}

#[test]
fn the_carriers_end_with_no_close_handshake_is_an_abnormal_1006() {
    let mut s = accepted(0);
    s.ingest(&Example, b"").unwrap();
    assert_eq!(
        s.take(),
        [
            Item::WireEnd {
                how: parts::END_FAILED,
                arg: 0
            },
            Item::Reset(1006),
            Item::Close { abort: true }
        ]
    );
}

#[test]
fn a_protocol_break_fails_with_1002() {
    let mut s = accepted(0);
    // Unmasked client frame violates RFC 6455 section 5.1.
    s.ingest(&Example, &server_frame(1, b"x")).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1002));
    assert!(items.contains(&Item::Reset(1002)));
}

#[test]
fn a_message_within_the_frame_limit_goes_out_as_one_frame() {
    let mut s = accepted(0);
    s.emit(&Example, E_BODY, MSG_TEXT, &[b"he"]).unwrap();
    assert!(s.take().is_empty(), "held until its last fragment");
    say(&mut s, b"llo");
    assert_eq!(wire_of(&s.take()), server_frame(1, b"hello"));
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&[1, 2]])
        .unwrap();
    assert_eq!(wire_of(&s.take()), server_frame(2, &[1, 2]));
}

#[test]
fn outgoing_frames_keep_one_message_and_account_for_each_payload() {
    let mut server = accepted(8);
    let text = "a€bc".as_bytes();
    server
        .send_message(&Example, Outbound::new(true, text.to_vec()).unwrap(), 2)
        .unwrap();
    assert_eq!(
        server.take(),
        [
            Item::Write(vec![0x01, 2]),
            Item::Payload(text[..2].to_vec()),
            Item::Write(vec![0x00, 2]),
            Item::Payload(text[2..4].to_vec()),
            Item::Write(vec![0x80, 2]),
            Item::Payload(text[4..].to_vec()),
        ]
    );
    assert_eq!(server.payload_out, text.len() as u64);

    let mut client = Session::dialled_with(8, false);
    client.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    client.ingest(&Example, &answer_101()).unwrap();
    client.take();
    client
        .send_message(&Example, Outbound::new(false, vec![0xff, 2, 3]).unwrap(), 2)
        .unwrap();
    let wire = wire_of(&client.take());
    assert_eq!((wire[0], wire[8]), (0x02, 0x80));
    assert_ne!(read_masked(&wire).0, read_masked(&wire[8..]).0);
    assert_eq!(server.ingest(&Example, &wire).unwrap(), wire.len());
    assert_eq!(
        server.take(),
        [Item::Body {
            flags: MSG_BINARY | MSG_FIN,
            bytes: Bytes::from_static(&[0xff, 2, 3]),
        }]
    );
}

#[test]
fn a_text_message_that_is_not_utf8_is_refused_not_sent() {
    let mut s = accepted(0);
    let fail = s
        .emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[b"\xff"])
        .unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
    assert!(s.take().is_empty());
}

#[test]
fn a_message_over_the_ceiling_is_not_buffered() {
    let mut s = accepted(4);
    let fail = s
        .emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&[0; 5]])
        .unwrap_err();
    assert_eq!(fail.code(), failed::F_LIMIT);
    assert!(s.take().is_empty());
    let State::Open(open) = &s.state else {
        panic!("still open")
    };
    assert_eq!(open.message.capacity(), 0);
}

#[test]
fn a_big_inbound_message_is_cut_into_records_with_fin_on_the_last() {
    let mut s = accepted(0);
    let big = vec![b'a'; PIECE * 2 + 5];
    s.ingest(&Example, &frame(true, 2, &big)).unwrap();
    let items = s.take();
    let flags: Vec<u32> = items
        .iter()
        .filter_map(|i| match i {
            Item::Body { flags, .. } => Some(*flags),
            _ => None,
        })
        .collect();
    assert_eq!(flags, [MSG_BINARY, MSG_BINARY, MSG_BINARY | MSG_FIN]);
}

#[test]
fn core_ending_the_conn_writes_the_close_frame_its_reason_maps_to() {
    for (reason, code) in [
        (CR_DRAIN, 1012),
        (CR_NORMAL, 1000),
        (CR_REVOKED, 1008),
        (CR_TIMEOUT, 1013),
    ] {
        let mut s = accepted(0);
        s.emit(&Example, E_CLOSE, reason, &[b""]).unwrap();
        let items = s.take();
        assert!(
            items.iter().all(|i| matches!(i, Item::Write(_))),
            "WRITE only: {items:?}"
        );
        assert_eq!(close_code(&items), Some(code), "reason {reason}");
    }
}

#[test]
fn core_closing_a_conn_with_no_stream_names_no_stream() {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_CLOSE, CR_NORMAL, &[b""]).unwrap();
    let items = s.take();
    assert!(
        items
            .iter()
            .all(|i| !matches!(i, Item::WireEnd { .. } | Item::Write(_) | Item::Payload(_))),
        "nothing names stream 1: {items:?}"
    );
}

#[test]
fn a_refusal_after_the_101_is_a_close_frame_with_the_status_mapped_and_the_text_cut() {
    let mut s = accepted(0);
    s.emit(&Example, E_REFUSE, 403, &[b"no entry"]).unwrap();
    let items = s.take();
    let [Item::Write(wire), Item::WireEnd {
        how: parts::END_FLUSH,
        arg: 0,
    }] = items.as_slice()
    else {
        panic!("one write, then the stream's end: {items:?}")
    };
    assert_eq!(u16::from_be_bytes([wire[2], wire[3]]), 1008);
    assert_eq!(&wire[4..], b"no entry");

    let mut s = accepted(0);
    s.emit(
        &Example,
        E_REFUSE,
        503 | E_REFUSE_HEAD_SENT,
        &[&vec![b'x'; 400]],
    )
    .unwrap();
    let items = s.take();
    let [Item::Write(wire), Item::WireEnd { .. }] = items.as_slice() else {
        panic!("one write, then the stream's end: {items:?}")
    };
    assert_eq!(u16::from_be_bytes([wire[2], wire[3]]), 1011);
    assert_eq!(wire.len(), 2 + 2 + 123, "the reason is cut to 123 bytes");
}

#[test]
fn an_ordinary_refusal_with_an_unfinished_body_ends_failed() {
    for fragment in [b"half".as_slice(), b""] {
        let mut s = accepted(0);
        s.emit(&Example, E_BODY, MSG_TEXT, &[fragment]).unwrap();
        s.emit(&Example, E_REFUSE, 403, &[]).unwrap();
        assert_eq!(
            s.take(),
            [
                Item::Write(server_frame(8, &1008u16.to_be_bytes())),
                Item::WireEnd {
                    how: parts::END_FAILED,
                    arg: 0,
                },
            ]
        );
    }
}

#[test]
fn an_ordinary_refusal_after_a_fragment_was_discarded_ends_failed() {
    let mut s = accepted(4);
    s.emit(&Example, E_BODY, MSG_TEXT, &[b"half"]).unwrap();
    let fail = s
        .emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[b"!"])
        .unwrap_err();
    assert_eq!(fail.code(), failed::F_LIMIT);
    s.emit(&Example, E_REFUSE, 403, &[]).unwrap();
    assert_eq!(
        s.take(),
        [
            Item::Write(server_frame(8, &1008u16.to_be_bytes())),
            Item::WireEnd {
                how: parts::END_FAILED,
                arg: 0,
            },
        ]
    );
}

#[test]
fn an_ordinary_refusal_after_all_body_bytes_were_sent_ends_flush() {
    let mut s = accepted(0);
    say(&mut s, b"whole");
    assert_eq!(wire_of(&s.take()), server_frame(1, b"whole"));
    s.emit(&Example, E_REFUSE, 403, &[]).unwrap();
    assert_eq!(
        s.take(),
        [
            Item::Write(server_frame(8, &1008u16.to_be_bytes())),
            Item::WireEnd {
                how: parts::END_FLUSH,
                arg: 0,
            },
        ]
    );
}

#[test]
fn the_end_of_the_stream_sends_a_normal_close() {
    let mut s = accepted(0);
    s.emit(&Example, E_END, 0, &[b""]).unwrap();
    assert_eq!(close_code(&s.take()), Some(1000));
}

#[test]
fn an_ordinary_stall_reset_immediately_closes_with_retry_later() {
    let mut s = accepted(0);
    s.emit(&Example, piece::RESET, RESET_STALLED, &[]).unwrap();
    assert_eq!(
        s.take(),
        [
            Item::Write(server_frame(8, &1013u16.to_be_bytes())),
            Item::WireEnd {
                how: parts::END_FAILED,
                arg: 0
            },
        ]
    );
}

fn dial_head() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/rt").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put_pair(tag::PAIR, "authorization", b"Bearer t").unwrap();
    r.as_bytes().to_vec()
}

fn answer_101() -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\n\r\n"
    )
    .into_bytes()
}

fn dialled_open() -> Session {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.take();
    s
}

fn say(s: &mut Session, text: &[u8]) {
    s.emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[text])
        .unwrap();
}

#[test]
fn a_dial_writes_its_request_and_opens_stream_one() {
    let mut s = Session::dialled(0);
    assert!(s.take().is_empty(), "nothing goes out before the head");
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    let items = s.take();
    assert_eq!(items[0], Item::Opened);
    let Item::Write(wire) = &items[1] else {
        panic!("the request: {items:?}")
    };
    let text = String::from_utf8(wire.clone()).unwrap();
    assert!(text.starts_with("GET /rt HTTP/1.1\r\nhost: api.test\r\n"));
    assert!(
        text.contains(&format!("sec-websocket-key: {KEY}\r\n"))
            && text.contains("authorization: Bearer t\r\n")
    );
}

#[test]
fn a_dials_101_opens_the_session_and_what_follows_is_frames() {
    let mut s = dialled_open();
    let mut wire = b"HTTP/1.1 100 Continue\r\n\r\n".to_vec();
    wire.extend_from_slice(&answer_101());
    let split = wire.len() - 1;
    wire.extend_from_slice(&server_frame(1, b"hi"));
    let (a, b) = wire.split_at(split);
    s.ingest(&Example, a).unwrap();
    assert!(s.take().is_empty(), "the head is not whole");
    s.ingest(&Example, b).unwrap();
    let items = s.take();
    assert!(matches!(&items[0], Item::Head { end: false, .. }));
    assert_eq!(
        items[1],
        Item::Body {
            flags: MSG_TEXT | MSG_FIN,
            bytes: Bytes::from_static(b"hi")
        }
    );
}

#[test]
fn messages_written_before_the_101_go_out_after_it() {
    let mut s = dialled_open();
    say(&mut s, b"early");
    assert!(s.take().is_empty(), "held");
    s.ingest(&Example, &answer_101()).unwrap();
    let items = s.take();
    let Some(Item::Write(wire)) = items.iter().find(|i| matches!(i, Item::Write(_))) else {
        panic!("the held message is written: {items:?}")
    };
    assert_eq!(wire[0], 0x81, "a text frame, masked by the dialled end");
    assert_ne!(wire[1] & 0x80, 0);
}

#[test]
fn a_101_with_the_wrong_accept_fails_the_exchange() {
    let mut s = dialled_open();
    let bad = String::from_utf8(answer_101())
        .unwrap()
        .replace(ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let fail = s.ingest(&Example, bad.as_bytes()).unwrap_err();
    assert_eq!(fail.code(), failed::F_PROTOCOL);
}

#[test]
fn a_refused_upgrade_hands_up_its_head_and_body() {
    let mut s = dialled_open();
    s.ingest(
        &Example,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\nretry-after: 7\r\n\r\nnope",
    )
    .unwrap();
    let items = s.take();
    assert!(matches!(&items[0], Item::Head { end: false, .. }));
    assert_eq!(
        items[1],
        Item::Body {
            flags: 0,
            bytes: Bytes::from_static(b"nope")
        }
    );
    assert_eq!(
        &items[2..],
        [
            Item::WireEnd {
                how: parts::END_FAILED,
                arg: 0
            },
            Item::End,
            Item::Close { abort: false }
        ]
    );
}

#[test]
fn a_dial_the_carrier_ends_before_the_answer_fails() {
    let mut s = dialled_open();
    s.ingest(&Example, b"HTTP/1.1 101 ").unwrap();
    assert!(s.ingest(&Example, b"").is_err());
}

/// Crypto stub whose mask draw fails or panics.
struct HostMasks {
    failure: Option<Fail>,
}

impl HostMasks {
    fn no_masks() -> Self {
        Self { failure: None }
    }
}

impl Crypto for HostMasks {
    fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail> {
        Example.sha1(data)
    }
    fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail> {
        // Distinct from `seeded::KEY` so tests verify seeded vs. host
        // key selection.
        Ok([0x5a; KEY_BYTES])
    }
    fn mask_bytes(&self, _: &mut [u8]) -> Result<(), Fail> {
        match &self.failure {
            Some(fail) => Err(fail.clone()),
            None => panic!("a mask was drawn"),
        }
    }
}

fn read_masked(wire: &[u8]) -> ([u8; 4], Vec<u8>) {
    assert_ne!(wire[1] & 0x80, 0, "a client frame is masked");
    let len = usize::from(wire[1] & 0x7f);
    let key: [u8; 4] = wire[2..6].try_into().unwrap();
    let payload = wire[6..6 + len]
        .iter()
        .enumerate()
        .map(|(k, b)| b ^ key[k % 4])
        .collect();
    (key, payload)
}

fn two_dialled_masks(seeded: bool) -> ([u8; 4], [u8; 4]) {
    let mut s = Session::dialled_with(0, seeded);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.take();
    say(&mut s, b"one");
    say(&mut s, b"two");
    s.ingest(&Example, &answer_101()).unwrap();
    let wire = wire_of(&s.take());
    let (first, payload) = read_masked(&wire);
    assert_eq!(payload, b"one");
    let (second, payload) = read_masked(&wire[6 + 3..]);
    assert_eq!(payload, b"two");
    (first, second)
}

#[test]
fn a_dialled_frames_masks_are_the_hosts_bytes_one_fresh_mask_per_frame() {
    let (first, second) = two_dialled_masks(false);
    assert_eq!(first, [0xa0, 0xa1, 0xa2, 0xa3]);
    assert_eq!(second, [0xa4, 0xa5, 0xa6, 0xa7]);
}

#[test]
fn a_seeded_dials_frames_carry_the_all_zero_mask() {
    assert_eq!(two_dialled_masks(true), ([0; 4], [0; 4]));
}

#[test]
fn a_seeded_dial_draws_no_masks_and_sends_the_fixed_key() {
    let host = HostMasks::no_masks();
    assert_ne!(
        handshake::key_text(&host.key_bytes().unwrap()),
        *seeded::KEY,
        "host key must differ from seeded::KEY to distinguish seeded vs ordinary key selection"
    );
    let mut s = Session::dialled_with(0, true);
    s.emit(&host, E_HEAD, 0, &[&dial_head()]).unwrap();
    let wire = wire_of(&s.take());
    let text = String::from_utf8(wire).unwrap();
    let key = std::str::from_utf8(seeded::KEY).unwrap();
    assert!(text.contains(&format!("sec-websocket-key: {key}\r\n")));

    struct OrdinaryHost;
    impl Crypto for OrdinaryHost {
        fn sha1(&self, data: &[u8]) -> Result<[u8; SHA1_BYTES], Fail> {
            assert_eq!(
                data,
                b"WlpaWlpaWlpaWlpaWlpaWg==258EAFA5-E914-47DA-95CA-C5AB0DC85B11".as_slice()
            );
            Ok([0x11; SHA1_BYTES])
        }
        fn key_bytes(&self) -> Result<[u8; KEY_BYTES], Fail> {
            Ok([0x5a; KEY_BYTES])
        }
        fn mask_bytes(&self, buf: &mut [u8]) -> Result<(), Fail> {
            Example.mask_bytes(buf)
        }
    }
    let mut ordinary = Session::dialled_with(0, false);
    ordinary
        .emit(&OrdinaryHost, E_HEAD, 0, &[&dial_head()])
        .unwrap();
    let wire = wire_of(&ordinary.take());
    let text = String::from_utf8(wire).unwrap();
    assert!(text.contains("sec-websocket-key: WlpaWlpaWlpaWlpaWlpaWg==\r\n"));
    assert!(!text.contains(&format!("sec-websocket-key: {key}\r\n")));
}

#[test]
fn only_a_test_seeded_build_dials_seeded() {
    assert_eq!(Session::dialled(0).seeded, cfg!(feature = "test-seeded"));
}

#[test]
fn a_host_that_cannot_draw_masks_fails_the_dial_never_a_predictable_mask() {
    let mut s = Session::dialled_with(0, false);
    let broken = HostMasks {
        failure: Some(Fail::failed_because(failed::F_UNAVAILABLE, "no entropy")),
    };
    let fail = s.emit(&broken, E_HEAD, 0, &[&dial_head()]).unwrap_err();
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    assert!(s.take().is_empty(), "no request goes out");
}

#[test]
fn an_accepted_end_draws_no_masks() {
    let host = HostMasks::no_masks();
    let mut s = Session::accept(&host, Head::of(&head(&good(), &[])), b"", 0).unwrap();
    s.take();
    s.ingest(&host, &frame(true, 9, b"p")).unwrap();
    s.emit(&host, E_BODY, MSG_TEXT | MSG_FIN, &[b"out"])
        .unwrap();
    s.timer(&host).unwrap();
}

fn marked(mark: u8) -> Vec<u8> {
    frame(true, 2, &vec![mark; 600 * 1024])
}

fn marks(items: &[Item]) -> Vec<u8> {
    items
        .iter()
        .filter_map(|item| match item {
            Item::Body { flags, bytes } if flags & MSG_FIN != 0 => bytes.last().copied(),
            _ => None,
        })
        .collect()
}

#[test]
fn reading_stops_at_the_high_water_mark_and_the_timer_reads_what_was_left() {
    let mut s = accepted(0);
    s.ingest(&Example, &[marked(1), marked(2), marked(3)].concat())
        .unwrap();
    assert_eq!(marks(&s.take()), [1, 2]);
    s.timer(&Example).unwrap();
    assert_eq!(marks(&s.take()), [3]);
    s.timer(&Example).unwrap();
    assert!(s.take().is_empty(), "nothing is read twice");
}

#[test]
fn bytes_that_arrive_while_reading_is_stopped_are_read_behind_what_was_left() {
    let mut s = accepted(0);
    let third = marked(3);
    let (half, rest) = third.split_at(third.len() / 2);
    s.ingest(&Example, &[marked(1), marked(2), half.to_vec()].concat())
        .unwrap();
    assert_eq!(marks(&s.take()), [1, 2]);
    s.ingest(&Example, &[rest.to_vec(), marked(4)].concat())
        .unwrap();
    assert_eq!(marks(&s.take()), [3, 4]);
}

fn wire_of(items: &[Item]) -> Vec<u8> {
    items
        .iter()
        .flat_map(|item| match item {
            Item::Write(bytes) | Item::Payload(bytes) | Item::Conn(bytes) => bytes.clone(),
            _ => Vec::new(),
        })
        .collect()
}

fn sealed_dial_head() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws?name=m").unwrap();
    r.put_text(tag::H_AUTHORITY, "peer.test").unwrap();
    r.put_text(tag::H_SCHEME, "wss").unwrap();
    r.put_pair(tag::PAIR, "sec-websocket-protocol", b"sub-a")
        .unwrap();
    let mut query = Vec::new();
    query.extend_from_slice(&3u32.to_le_bytes());
    query.extend_from_slice(&12u32.to_le_bytes());
    query.extend_from_slice(b"key");
    r.put(0x0028, &query).unwrap();
    let mut line = Vec::new();
    line.extend_from_slice(&13u32.to_le_bytes());
    line.extend_from_slice(&40u32.to_le_bytes());
    line.extend_from_slice(b"authorization");
    r.put(0x0027, &line).unwrap();
    r.as_bytes().to_vec()
}

#[test]
fn a_dial_with_sealed_values_states_their_places_and_writes_no_byte_of_them() {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&sealed_dial_head()]).unwrap();
    let items = s.take();
    assert_eq!(
        items[0],
        Item::Opened,
        "STREAM_OPENED comes before any part"
    );
    let shape: Vec<String> = items[1..]
        .iter()
        .map(|item| match item {
            Item::Write(bytes) => format!("control {}", String::from_utf8_lossy(bytes)),
            Item::Sealed { slot, len } => format!("sealed {slot} {len}"),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(shape.len(), 5, "{shape:?}");
    assert_eq!(shape[0], "control GET /ws?name=m&key=");
    assert_eq!(shape[1], "sealed 0 12");
    assert!(shape[2].starts_with("control  HTTP/1.1\r\nhost: peer.test\r\n"));
    assert!(shape[2].ends_with("authorization: "), "{shape:?}");
    assert_eq!(shape[3], "sealed 1 40");
    assert_eq!(shape[4], "control \r\n\r\n");
}

#[test]
fn a_message_is_header_then_payload_and_the_end_mark_follows_the_close_at_the_engines_end() {
    let mut s = accepted(0);
    s.take();
    say(&mut s, b"hello");
    let items = s.take();
    assert_eq!(
        items,
        [
            Item::Write(server_frame(1, b"hello")[..2].to_vec()),
            Item::Payload(b"hello".to_vec())
        ]
    );
    assert_eq!(wire_of(&items), server_frame(1, b"hello"));

    s.emit(&Example, E_END, 0, &[]).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1000));
    assert_eq!(
        items.last(),
        Some(&Item::WireEnd {
            how: crate::parts::END_FLUSH,
            arg: 0
        })
    );
    s.emit(&Example, E_CLOSE, CR_NORMAL, &[]).unwrap();
    assert!(s.take().iter().all(|item| !matches!(
        item,
        Item::Write(_) | Item::Payload(_) | Item::WireEnd { .. }
    )));
}

#[test]
fn an_outbound_payload_over_one_piece_keeps_its_header_and_payload_separate() {
    let mut s = accepted(0);
    let payload = vec![b'x'; PIECE + 1];
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&payload])
        .unwrap();
    let items = s.take();
    let [Item::Write(head), Item::Payload(first), Item::Payload(last)] = items.as_slice() else {
        panic!("one header and two payload parts");
    };
    let [hi, lo] = ((PIECE + 1) as u16).to_be_bytes();
    assert_eq!(head, &[0x82, 126, hi, lo]);
    assert_eq!(first, &payload[..PIECE]);
    assert_eq!(last, &payload[PIECE..]);
}

#[test]
fn an_unfinished_message_ends_the_stream_failed() {
    let mut s = accepted(0);
    s.take();
    s.emit(&Example, E_BODY, MSG_TEXT, &[b"half"]).unwrap();
    s.emit(&Example, E_END, 0, &[]).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1011), "the peer is told of it");
    assert_eq!(
        items.last(),
        Some(&Item::WireEnd {
            how: crate::parts::END_FAILED,
            arg: 0
        })
    );
}

fn only_record(answer: &[u8], tag: u16) -> busbar_plugin_sdk::records::Rec<'_> {
    let mut records = busbar_plugin_sdk::records::Records::new(answer);
    let record = records.next().expect("missing record").unwrap();
    assert_eq!(record.tag, tag);
    assert!(records.next().is_none(), "unexpected trailing record");
    record
}

fn assert_wire_part(answer: &[u8], stream: u64, class: u32, bytes: &[u8]) {
    use busbar_plugin_sdk::transport as abi;
    let (part, payload) = only_record(answer, abi::tag::WIRE_PART)
        .pod_tail::<abi::WirePart>()
        .unwrap();
    assert_eq!((part.stream, part.class, payload), (stream, class, bytes));
}

#[test]
fn an_outbound_message_over_the_ceiling_across_fragments_is_refused_and_dropped() {
    let mut s = accepted(4);
    s.emit(&Example, E_BODY, MSG_BINARY, &[&[0; 3]]).unwrap();
    let fail = s
        .emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&[0; 2]])
        .unwrap_err();
    assert_eq!(fail.code(), failed::F_LIMIT);
    assert!(s.take().is_empty());
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&[1, 1]])
        .unwrap();
    assert_eq!(wire_of(&s.take()), server_frame(2, &[1, 1]));
}

#[test]
fn an_inbound_message_over_the_ceiling_across_frames_ends_the_stream_failed_with_1009() {
    let mut s = accepted(8);
    s.ingest(
        &Example,
        &[frame(false, 2, &[7; 5]), frame(true, 0, &[7; 5])].concat(),
    )
    .unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1009));
    assert!(items.contains(&Item::Reset(1009)));
}

#[test]
fn messages_ahead_of_a_bad_byte_are_still_read_while_reading_is_stopped() {
    let mut s = accepted(0);
    s.ingest(
        &Example,
        &[marked(1), marked(2), marked(3), frame(false, 1, b"ok\xff")].concat(),
    )
    .unwrap();
    assert_eq!(marks(&s.take()), [1, 2]);
    s.timer(&Example).unwrap();
    let items = s.take();
    assert_eq!(marks(&items), [3], "the message ahead of the bad byte");
    assert!(items.contains(&Item::Reset(1007)));
}

#[test]
fn a_ping_burst_that_outruns_the_mask_stock_pauses_reading_instead_of_failing() {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    let mut wire = server_frame(9, b"").repeat(MASK_STOCK / 4 + 100);
    wire.extend_from_slice(&server_frame(1, b"hi"));
    s.ingest(&Example, &wire).unwrap();
    let items = s.take();
    assert!(
        !items
            .iter()
            .any(|i| matches!(i, Item::Reset(_) | Item::Close { .. })),
        "the conn stays up: {items:?}"
    );
    s.timer(&Example).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::Body {
        flags: MSG_TEXT | MSG_FIN,
        bytes: Bytes::from_static(b"hi")
    }));
    assert!(!items.iter().any(|i| matches!(i, Item::Reset(_))));
}

#[test]
fn a_text_message_held_before_the_101_is_judged_when_it_is_held() {
    let mut s = dialled_open();
    let fail = s
        .emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[b"\xff"])
        .unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
    let mut wire = answer_101();
    wire.extend_from_slice(&server_frame(1, b"hi"));
    s.ingest(&Example, &wire).unwrap();
    assert!(s.take().contains(&Item::Body {
        flags: MSG_TEXT | MSG_FIN,
        bytes: Bytes::from_static(b"hi")
    }));
}

#[test]
fn core_closing_a_dial_whose_request_is_still_queued_writes_no_opened_or_sealed_record() {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&sealed_dial_head()]).unwrap();
    s.emit(&Example, E_CLOSE, CR_NORMAL, &[]).unwrap();
    let items = s.take();
    assert!(
        items
            .iter()
            .all(|i| matches!(i, Item::Write(_) | Item::Payload(_) | Item::Conn(_))),
        "{items:?}"
    );
}

#[test]
fn a_refused_upgrade_in_a_coding_this_transport_cannot_read_still_hands_up_its_head() {
    let mut s = dialled_open();
    s.ingest(
        &Example,
        b"HTTP/1.1 403 Forbidden\r\ntransfer-encoding: gzip, chunked\r\n\r\n",
    )
    .unwrap();
    let items = s.take();
    assert!(
        matches!(&items[0], Item::Head { end: true, .. }),
        "{items:?}"
    );
    assert!(items.contains(&Item::Reset(1002)));
}

#[test]
fn a_fragment_written_before_the_101_is_continued_after_it() {
    let mut s = dialled_open();
    s.emit(&Example, E_BODY, MSG_TEXT, &[b"abc"]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    say(&mut s, b"def");
    let wire = wire_of(&s.take());
    let (_, payload) = read_masked(&wire);
    assert_eq!(wire[0], 0x81, "one whole text frame");
    assert_eq!(payload, b"abcdef");
    assert_eq!(wire.len(), 6 + 6, "nothing but that frame");
}

#[test]
fn a_terminal_before_the_101_drops_what_the_dial_holds() {
    let mut s = dialled_open();
    say(&mut s, b"held");
    s.emit(&Example, piece::RESET, 1001, &[]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    let items = s.take();
    assert!(
        items.iter().any(|i| matches!(i, Item::Head { .. })),
        "{items:?}"
    );
    assert_eq!(dialled_close(&items), (1001, Vec::new()));
}

fn dialled_close(items: &[Item]) -> (u16, Vec<u8>) {
    let writes: Vec<&Vec<u8>> = items
        .iter()
        .filter_map(|item| match item {
            Item::Conn(w) => Some(w),
            Item::Write(_) | Item::Payload(_) | Item::Staged { .. } => {
                panic!("nothing of the stream's is written after its end: {items:?}")
            }
            _ => None,
        })
        .collect();
    let [wire] = writes.as_slice() else {
        panic!("one close frame: {items:?}")
    };
    assert_eq!(wire[0], 0x88, "a close frame: {items:?}");
    let (_, payload) = read_masked(wire);
    (
        u16::from_be_bytes([payload[0], payload[1]]),
        payload[2..].to_vec(),
    )
}

#[test]
fn a_refusal_before_the_101_sends_its_close_frame_once_the_101_opens_the_conn() {
    let mut s = dialled_open();
    s.emit(&Example, E_REFUSE, 403, &[b"denied"]).unwrap();
    assert_eq!(
        s.take(),
        [Item::WireEnd {
            how: parts::END_FAILED,
            arg: 0
        }]
    );
    say(&mut s, b"late");
    assert_eq!(s.given, 0, "a dropped message is not given");
    s.ingest(&Example, &answer_101()).unwrap();
    let items = s.take();
    assert!(
        matches!(items.first(), Some(Item::Head { end: false, .. })),
        "{items:?}"
    );
    assert_eq!(dialled_close(&items), (1008, b"denied".to_vec()));
    say(&mut s, b"later");
    assert!(s.take().is_empty());
}

#[test]
fn an_end_before_the_101_sends_close_1000_and_nothing_it_held() {
    let mut s = dialled_open();
    say(&mut s, b"held");
    s.emit(&Example, E_END, 0, &[]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    assert_eq!(dialled_close(&s.take()), (1000, Vec::new()));
}

#[test]
fn a_frame_header_declaring_a_huge_length_is_refused_not_reserved() {
    let mut s = accepted(usize::MAX);
    let mut header = vec![0x82, 0x80 | 127];
    header.extend_from_slice(&(1u64 << 40).to_be_bytes());
    header.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    s.ingest(&Example, &header).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1009));
    assert!(items.contains(&Item::Reset(1009)));
}

#[test]
fn a_long_masked_text_fragment_is_judged_at_its_bad_byte_and_a_valid_one_passes() {
    let mut payload = vec![b'a'; 21];
    payload.push(0xff);
    let mut s = accepted(0);
    s.ingest(&Example, &frame(false, 1, &payload)).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1007));
    assert!(!items.iter().any(|i| matches!(i, Item::Body { .. })));

    let text = format!("abc{}", "\u{20ac}".repeat(300));
    let mut s = accepted(0);
    s.ingest(&Example, &frame(false, 1, text.as_bytes()))
        .unwrap();
    s.ingest(&Example, &frame(true, 0, b"x")).unwrap();
    assert_eq!(
        s.take(),
        [Item::Body {
            flags: MSG_TEXT | MSG_FIN,
            bytes: Bytes::from(format!("{text}x"))
        }]
    );
}

#[test]
fn a_message_refused_over_the_ceiling_leaves_no_buffer_behind() {
    let mut s = accepted(64);
    s.emit(&Example, E_BODY, MSG_BINARY, &[&[0; 60]]).unwrap();
    assert!(s
        .emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&[0; 8]])
        .is_err());
    let State::Open(open) = &s.state else {
        panic!("still open")
    };
    assert_eq!(open.message.capacity(), 0);
}

#[test]
fn a_refusal_whose_status_is_not_4xx_or_5xx_is_refused_and_sends_nothing() {
    for status in [0, 200, 399, 600] {
        let mut s = accepted(0);
        let fail = s.emit(&Example, E_REFUSE, status, &[b"no"]).unwrap_err();
        assert_eq!(fail.code(), refused::R_INVALID, "status {status}");
        assert!(s.take().is_empty(), "status {status}");
    }
}

#[test]
fn a_dial_holds_at_most_its_cap_of_messages_before_the_101() {
    let mut s = dialled_open();
    for _ in 0..MAX_HELD_MESSAGES {
        s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[b"m"])
            .unwrap();
    }
    let fail = s
        .emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[b"m"])
        .unwrap_err();
    assert_eq!(fail.code(), failed::F_LIMIT);
}

#[test]
fn a_peer_close_with_a_code_no_endpoint_may_send_fails_with_1002() {
    for code in [0u16, 999, 1005, 1006, 1015, 5000] {
        let mut s = accepted(0);
        s.ingest(&Example, &frame(true, 8, &code.to_be_bytes()))
            .unwrap();
        let items = s.take();
        assert!(items.contains(&Item::Reset(1002)), "code {code}: {items:?}");
        assert!(!items.contains(&Item::End), "code {code}");
    }
}

#[test]
fn a_dialled_end_fails_server_text_that_turns_invalid_with_1007() {
    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    s.ingest(&Example, &[0x01, 3, b'o', b'k', 0xff]).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::Reset(1007)), "{items:?}");
    assert!(!items.iter().any(|i| matches!(i, Item::Body { .. })));
}

fn taken_of(out: &Reply) -> Vec<(u32, u32)> {
    busbar_plugin_sdk::records::Records::new(out.as_bytes())
        .map(|r| r.expect("well framed"))
        .filter(|r| r.tag == 0x0121)
        .map(|r| {
            assert_eq!(r.body.len(), 8, "TAKEN is a U32Rec");
            (
                u32::from_le_bytes(r.body[..4].try_into().unwrap()),
                u32::from_le_bytes(r.body[4..].try_into().unwrap()),
            )
        })
        .collect()
}

#[test]
fn taken_states_the_whole_input_of_one_message_once() {
    use busbar_plugin_sdk::records::Records;
    use busbar_plugin_sdk::transport as abi;

    let mut s = accepted(0);
    let one = frame(true, 1, b"hello");
    let mut out = Reply::new();
    crate::ingest_into(&Example, || 1_000_000_000, &mut s, &one, &mut out).unwrap();

    let mut recs = Records::new(out.as_bytes()).map(|r| r.expect("well framed"));
    let first = recs.next().expect("TAKEN record");
    assert_eq!(first.tag, 0x0121, "TAKEN is the first record");
    assert_eq!(taken_of(&out), [(one.len() as u32, 0)]);

    let bodies: Vec<(u32, Vec<u8>)> = recs
        .filter(|r| r.tag == abi::tag::STREAM_BODY)
        .map(|r| {
            let (body, payload) = r.pod_tail::<abi::StreamBody>().unwrap();
            (body.flags, payload.to_vec())
        })
        .collect();
    assert_eq!(bodies, [(MSG_TEXT | MSG_FIN, b"hello".to_vec())]);
}

#[test]
fn a_pipelined_pair_is_taken_whole_and_both_messages_are_read_from_it() {
    use busbar_plugin_sdk::records::Records;
    use busbar_plugin_sdk::transport as abi;

    let mut both = frame(true, 1, b"one");
    both.extend(frame(true, 1, b"two"));
    let mut s = accepted(0);
    let mut out = Reply::new();
    crate::ingest_into(&Example, || 1_000_000_000, &mut s, &both, &mut out).unwrap();

    let mut recs = Records::new(out.as_bytes()).map(|r| r.expect("well framed"));
    let first = recs.next().expect("TAKEN record");
    assert_eq!(first.tag, 0x0121, "TAKEN is the first record");
    assert_eq!(taken_of(&out), [(both.len() as u32, 0)]);

    let bodies: Vec<(u32, Vec<u8>)> = recs
        .filter(|r| r.tag == abi::tag::STREAM_BODY)
        .map(|r| {
            let (body, payload) = r.pod_tail::<abi::StreamBody>().unwrap();
            (body.flags, payload.to_vec())
        })
        .collect();
    assert_eq!(
        bodies,
        [
            (MSG_TEXT | MSG_FIN, b"one".to_vec()),
            (MSG_TEXT | MSG_FIN, b"two".to_vec()),
        ]
    );
}

#[test]
fn a_timer_states_taken_zero() {
    use busbar_plugin_sdk::records::Records;
    use busbar_plugin_sdk::transport as abi;

    let mut s = accepted(0);
    s.ingest(&Example, &[marked(1), marked(2), marked(3)].concat())
        .unwrap();
    assert_eq!(marks(&s.take()), [1, 2]);
    assert!(s.more);

    let mut out = Reply::new();
    crate::timer_into(&Example, || 1_000_000_000, &mut s, &mut out).unwrap();

    let mut recs = Records::new(out.as_bytes()).map(|r| r.expect("well framed"));
    let first = recs.next().expect("TAKEN record");
    assert_eq!(first.tag, 0x0121, "TAKEN is the first record");
    assert_eq!(taken_of(&out), [(0, 0)]);

    let finished_marks: Vec<u8> = recs
        .filter(|r| r.tag == abi::tag::STREAM_BODY)
        .filter_map(|r| {
            let (body, payload) = r.pod_tail::<abi::StreamBody>().unwrap();
            (body.flags & MSG_FIN != 0)
                .then(|| payload.last().copied())
                .flatten()
        })
        .collect();
    assert_eq!(finished_marks, [3]);

    let mut idle_out = Reply::new();
    crate::timer_into(&Example, || 1_000_000_000, &mut s, &mut idle_out).unwrap();
    assert_eq!(taken_of(&idle_out), [(0, 0)]);
    let idle_tags: Vec<u16> = Records::new(idle_out.as_bytes())
        .map(|r| r.expect("well framed").tag)
        .collect();
    assert_eq!(idle_tags, [0x0121]);
}

#[test]
fn an_idle_dial_takes_nothing_of_the_bytes_that_reach_it() {
    let mut s = Session::dialled(0);
    let input = server_frame(1, b"early");
    let taken = s.ingest(&Example, &input).unwrap();
    assert_eq!(taken, 0);
}

#[test]
fn a_finished_session_takes_nothing_of_the_bytes_that_reach_it() {
    let mut s = dialled_open();
    s.ingest(
        &Example,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n",
    )
    .unwrap();
    let input = b"late bytes";
    let taken = s.ingest(&Example, input).unwrap();
    assert_eq!(taken, 0);
}

#[test]
fn bytes_behind_a_completed_non_101_answer_are_not_taken() {
    let mut s = dialled_open();
    let answer = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\n\r\nnope";
    let mut input = answer.to_vec();
    input.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
    let taken = s.ingest(&Example, &input).unwrap();
    assert!(taken < input.len(), "taken {taken} of {}", input.len());
    assert_eq!(taken, answer.len(), "the answer's own bytes, no more");
}

#[test]
fn bytes_behind_a_close_frame_are_not_taken() {
    let mut s = accepted(0);
    let close = frame(true, 8, &[0x03, 0xe8]);
    let mut input = close.clone();
    input.extend(frame(true, 1, b"after"));
    let taken = s.ingest(&Example, &input).unwrap();
    assert!(taken < input.len(), "taken {taken} of {}", input.len());
    assert_eq!(taken, close.len(), "up to the end of the close frame");
    let later = frame(true, 1, b"later");
    let taken = s.ingest(&Example, &later).unwrap();
    assert_eq!(taken, later.len());
}

#[test]
fn bytes_behind_a_protocol_failure_are_not_taken() {
    let mut s = accepted(0);
    let mut input = server_frame(1, b"x");
    input.extend(frame(true, 1, b"after"));
    let taken = s.ingest(&Example, &input).unwrap();
    assert!(taken < input.len(), "taken {taken} of {}", input.len());
    let later = frame(true, 1, b"later");
    let taken = s.ingest(&Example, &later).unwrap();
    assert_eq!(taken, later.len());
}

#[test]
fn ws_ingest_adapter_emits_actual_taken_on_residue() {
    let first_record_is_taken = |out: &Reply| {
        busbar_plugin_sdk::records::Records::new(out.as_bytes())
            .next()
            .expect("at least one record")
            .expect("well framed")
            .tag
            == 0x0121
    };

    let mut s = accepted(0);
    let close = frame(true, 8, &[0x03, 0xe8]);
    let mut input = close.clone();
    input.extend(frame(true, 1, b"after"));
    let mut out = Reply::new();
    crate::ingest_into(&Example, || 1_000_000_000, &mut s, &input, &mut out).unwrap();
    assert!(first_record_is_taken(&out));
    assert_eq!(taken_of(&out), [(close.len() as u32, 0)]);
    assert!(close.len() < input.len());

    let mut out = Reply::new();
    let later = frame(true, 1, b"later");
    crate::ingest_into(&Example, || 1_000_000_000, &mut s, &later, &mut out).unwrap();
    assert!(first_record_is_taken(&out));
    assert_eq!(taken_of(&out), [(later.len() as u32, 0)]);

    let mut idle = Session::dialled(0);
    let early = server_frame(1, b"early");
    let mut out = Reply::new();
    crate::ingest_into(&Example, || 1_000_000_000, &mut idle, &early, &mut out).unwrap();
    assert!(first_record_is_taken(&out));
    assert_eq!(taken_of(&out), [(0, 0)]);

    let mut dial = Session::dialled(0);
    dial.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    dial.take();
    let answer = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\n\r\nnope";
    let mut rx = answer.to_vec();
    rx.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
    let mut out = Reply::new();
    crate::ingest_into(&Example, || 1_000_000_000, &mut dial, &rx, &mut out).unwrap();
    assert!(first_record_is_taken(&out));
    assert_eq!(taken_of(&out), [(answer.len() as u32, 0)]);
    assert!(answer.len() < rx.len());
}

#[test]
fn an_empty_leading_text_fragment_keeps_its_text_kind_and_unfinished_end_fails() {
    let mut s = accepted(0);
    s.emit(&Example, E_BODY, MSG_TEXT, &[b""]).unwrap();
    s.emit(&Example, E_BODY, MSG_FIN, &[b"hi"]).unwrap();
    assert_eq!(wire_of(&s.take()), server_frame(1, b"hi"));

    let mut s = accepted(0);
    s.emit(&Example, E_BODY, MSG_TEXT, &[b""]).unwrap();
    s.emit(&Example, E_END, 0, &[]).unwrap();
    assert_eq!(
        s.take().last(),
        Some(&Item::WireEnd {
            how: parts::END_FAILED,
            arg: 0
        })
    );
}

#[test]
fn emit_body_after_peer_close_returns_ok_while_close_is_queued() {
    let mut s = accepted(0);
    let body = [0xaa; 64];
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&body])
        .unwrap();
    s.ingest(&Example, &frame(true, 8, &1000u16.to_be_bytes()))
        .unwrap();
    say(&mut s, b"late");
    let items = s.take();
    assert!(items.contains(&Item::Close { abort: false }));
    assert!(!items
        .iter()
        .any(|i| matches!(i, Item::Payload(p) if p.as_slice() == b"late")));
}

#[test]
fn ingest_backpressure_ahead_of_close_and_trailing_bytes_takes_whole_input() {
    let mut s = accepted(0);
    let mut input = marked(1);
    input.extend(marked(2));
    input.extend(frame(true, 8, &1000u16.to_be_bytes()));
    let trailing = frame(true, 1, b"trailing");
    input.extend_from_slice(&trailing);
    let taken = s.ingest(&Example, &input).unwrap();
    assert_eq!(taken, input.len() - trailing.len());

    let extra = frame(true, 1, b"extra");
    let taken_extra = s.ingest(&Example, &extra).unwrap();
    assert_eq!(taken_extra, extra.len());

    s.take();
    s.timer(&Example).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::End));
    assert!(items.contains(&Item::Close { abort: false }));
    assert!(!items.iter().any(|i| {
        matches!(i, Item::Body { bytes, .. } if bytes.as_ref() == b"trailing" || bytes.as_ref() == b"extra")
    }));
}

#[test]
fn non_minimal_extended_lengths_and_msb_set_fail_with_1002() {
    let mut s = accepted(0);
    let mut non_minimal_16 = Vec::new();
    non_minimal_16.extend_from_slice(&[0x81, 0x80 | 126]);
    non_minimal_16.extend_from_slice(&5u16.to_be_bytes());
    non_minimal_16.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    non_minimal_16.extend_from_slice(&[
        b'h' ^ 0x37,
        b'e' ^ 0xfa,
        b'l' ^ 0x21,
        b'l' ^ 0x3d,
        b'o' ^ 0x37,
    ]);
    s.ingest(&Example, &non_minimal_16).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1002));
    assert!(items.contains(&Item::Reset(1002)));
    assert!(!items.iter().any(|i| matches!(i, Item::Body { .. })));

    let mut s = accepted(0);
    let mut non_minimal_64 = Vec::new();
    non_minimal_64.extend_from_slice(&[0x82, 0x80 | 127]);
    non_minimal_64.extend_from_slice(&126u64.to_be_bytes());
    non_minimal_64.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    non_minimal_64.extend(std::iter::repeat_n(0x37u8, 126));
    s.ingest(&Example, &non_minimal_64).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1002));
    assert!(items.contains(&Item::Reset(1002)));
    assert!(!items.iter().any(|i| matches!(i, Item::Body { .. })));

    let mut s = accepted(usize::MAX);
    let mut msb_set = Vec::new();
    msb_set.extend_from_slice(&[0x82, 0x80 | 127]);
    msb_set.extend_from_slice(&(1u64 << 63).to_be_bytes());
    msb_set.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    s.ingest(&Example, &msb_set).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1002));
    assert!(items.contains(&Item::Reset(1002)));
}

#[test]
fn small_message_limit_allows_control_frames_up_to_125_bytes() {
    let mut s = accepted(1);
    let ping_payload = [b'p'; 125];
    s.ingest(&Example, &frame(true, 9, &ping_payload)).unwrap();
    assert_eq!(s.take(), [Item::Write(server_frame(10, &ping_payload))]);

    s.ingest(&Example, &frame(true, 8, &1000u16.to_be_bytes()))
        .unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1000));
    assert!(items.contains(&Item::End));

    let mut s = accepted(1);
    s.ingest(&Example, &frame(true, 2, b"ab")).unwrap();
    let items = s.take();
    assert_eq!(close_code(&items), Some(1009));
    assert!(items.contains(&Item::Reset(1009)));
}

#[test]
fn combined_head_and_text_stage_and_send_the_body_once() {
    let mut s = Session::dialled(8);
    let text = "a€".as_bytes();
    s.emit(
        &Example,
        E_HEAD | E_BODY,
        MSG_TEXT | MSG_FIN,
        &[&dial_head(), text],
    )
    .unwrap();
    assert_eq!(s.given, text.len() as u64);
    assert_eq!(s.payload_out, 0);
    assert!(matches!(
        s.take().as_slice(),
        [Item::Opened, Item::Write(_)]
    ));
    s.ingest(&Example, &answer_101()).unwrap();
    let wire = wire_of(&s.take());
    assert_eq!(wire[0], 0x81);
    assert_eq!(read_masked(&wire).1, text);
    assert_eq!(s.payload_out, s.given);
}

#[test]
fn combined_head_and_invalid_body_leaves_idle_session_unchanged() {
    let mut s = Session::dialled(0);
    let fail = s
        .emit(
            &Example,
            E_HEAD | E_BODY,
            MSG_TEXT | MSG_FIN,
            &[&dial_head(), b"\xff"],
        )
        .unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
    assert!(matches!(s.state, State::Idle), "state stays Idle on error");
    assert!(s.take().is_empty(), "no Item::Opened or request queued");
    assert_eq!(s.given, 0, "given stays 0");

    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    assert_eq!(s.take().first(), Some(&Item::Opened));
}

#[test]
fn close_reason_matches_lossy_truncation_across_the_cutoff() {
    for tail in ["🦀".as_bytes(), b"\xf0\x9f\x80", b"\xff"] {
        for space in 0..=4 {
            let mut input = vec![b'a'; REASON_MAX - space];
            input.extend_from_slice(tail);
            input.resize(4096, 0xff);
            let full = String::from_utf8_lossy(&input);
            assert_eq!(
                cut(&input).as_str(),
                &full[..full.floor_char_boundary(REASON_MAX)]
            );
        }
    }
}

#[test]
fn bytes_behind_a_capacity_failure_are_not_taken() {
    let mut s = accepted(4);
    let too_big = frame(true, 2, &[1, 2, 3, 4, 5]);
    let trailing = frame(true, 1, b"tail");
    let mut input = too_big.clone();
    input.extend(&trailing);
    let taken = s.ingest(&Example, &input).unwrap();
    assert!(
        taken <= too_big.len(),
        "taken {taken} exceeded rejected frame length {}",
        too_big.len()
    );
    let items = s.take();
    assert!(items.contains(&Item::Reset(1009)));
    assert_eq!(s.ingest(&Example, b"later").unwrap(), 5);
}

#[test]
fn flush_writes_wake_first_only_when_over_fits_and_repumps_when_drained() {
    use busbar_plugin_sdk::records::{Fixed, Records};
    use busbar_plugin_sdk::transport as abi;

    let mut s = accepted(0);
    let payload = [b'x'; 8 * 1024];
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[&payload])
        .unwrap();
    let mut out = Reply::new();
    s.flush_with(|| panic!("no wake is asked for"), &mut out);
    assert!(s.queue.items.is_empty());
    let (wire, _) = wire_and_closes(out.as_bytes());
    assert_eq!(wire[..4], [0x82, 126, 0x20, 0x00]);
    assert_eq!(wire[4..], payload);

    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 2, b"").repeat(10_000))
        .unwrap();
    assert!(!s.more && s.queue.bytes > FITS);
    let mut buf = [0u8; 512];
    let mut out = Fixed::new(&mut buf);
    s.flush_with(|| 42, &mut out);
    let mut recs = Records::new(out.as_bytes());
    let first = recs.next().expect("wake_at").unwrap();
    assert_eq!(first.tag, abi::tag::WAKE_AT);
    assert_eq!(first.pod::<abi::WakeAt>().unwrap().mono_ns, 42);
    assert!(!s.queue.items.is_empty());

    let mut rest = Reply::new();
    s.flush_with(|| 43, &mut rest);
    assert!(s.queue.items.is_empty());

    let mut s = accepted(0);
    s.ingest(&Example, &[marked(1), marked(2), marked(3)].concat())
        .unwrap();
    assert!(s.more);
    let mut big_out = Reply::new();
    s.flush_with(|| 77, &mut big_out);
    assert!(!s.more);
    assert!(s.queue.items.is_empty());
    let bodies: Vec<u8> = Records::new(big_out.as_bytes())
        .map(|r| r.unwrap())
        .filter(|r| r.tag == abi::tag::STREAM_BODY)
        .filter_map(|r| {
            let (body, payload) = r.pod_tail::<abi::StreamBody>().unwrap();
            (body.flags & MSG_FIN != 0)
                .then(|| payload.last().copied())
                .flatten()
        })
        .collect();
    assert_eq!(bodies, [1, 2, 3]);
}

#[test]
fn flush_writes_wake_after_items_when_under_fits_and_returns_when_wake_does_not_fit() {
    use busbar_plugin_sdk::records::{Fixed, Records};
    use busbar_plugin_sdk::transport as abi;

    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 2, b"").repeat(200))
        .unwrap();
    let mut tiny = [0u8; 8];
    let mut out = Fixed::new(&mut tiny);
    s.flush_with(|| 9, &mut out);
    assert!(out.is_empty());
    assert_eq!(s.queue.items.len(), 200);

    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 2, &[b'a'; 100])).unwrap();
    s.ingest(&Example, &frame(true, 2, &[b'b'; 100])).unwrap();
    let mut buf = [0u8; 180];
    let mut out = Fixed::new(&mut buf);
    s.flush_with(|| 99, &mut out);
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .map(|r| r.unwrap().tag)
        .collect();
    assert_eq!(tags, [abi::tag::STREAM_BODY, abi::tag::WAKE_AT]);
    assert_eq!(s.queue.items.len(), 1);
}

#[test]
fn answered_state_handles_multi_ingest_chunked_close_delimited_bodiless_and_truncated_eof() {
    let mut s = dialled_open();
    s.ingest(
        &Example,
        b"HTTP/1.1 403 Forbidden\r\ncontent-length: 10\r\n\r\nhello",
    )
    .unwrap();
    let second = b"worldextra";
    let taken = s.ingest(&Example, second).unwrap();
    assert_eq!(taken, 5);
    let items = s.take();
    assert!(items.contains(&Item::Body {
        flags: 0,
        bytes: Bytes::from_static(b"hello")
    }));
    assert!(items.contains(&Item::Body {
        flags: 0,
        bytes: Bytes::from_static(b"world")
    }));
    assert!(items.contains(&Item::End));
    assert!(items.contains(&Item::Close { abort: false }));

    let mut s = dialled_open();
    s.ingest(
        &Example,
        b"HTTP/1.1 502 Bad Gateway\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhel",
    )
    .unwrap();
    let chunk_tail = b"lo\r\n0\r\n\r\nextra";
    let taken = s.ingest(&Example, chunk_tail).unwrap();
    assert_eq!(taken, chunk_tail.len() - b"extra".len());
    let items = s.take();
    assert!(items.contains(&Item::Body {
        flags: 0,
        bytes: Bytes::from_static(b"hel")
    }));
    assert!(items.contains(&Item::Body {
        flags: 0,
        bytes: Bytes::from_static(b"lo")
    }));
    assert!(items.contains(&Item::End));

    let mut s = dialled_open();
    s.ingest(&Example, b"HTTP/1.1 500 Err\r\n\r\nabc").unwrap();
    s.ingest(&Example, b"def").unwrap();
    s.ingest(&Example, b"").unwrap();
    let items = s.take();
    assert!(items.contains(&Item::End));
    assert!(items.contains(&Item::Close { abort: false }));

    for status in ["204 No Content", "304 Not Modified"] {
        let mut s = dialled_open();
        let head_bytes = format!("HTTP/1.1 {status}\r\ncontent-length: 5\r\n\r\n");
        let mut wire = head_bytes.as_bytes().to_vec();
        wire.extend_from_slice(b"extra");
        let taken = s.ingest(&Example, &wire).unwrap();
        assert_eq!(taken, head_bytes.len());
        let items = s.take();
        assert!(matches!(&items[0], Item::Head { end: true, .. }));
        assert!(items.contains(&Item::End));
    }

    for resp in [
        &b"HTTP/1.1 403 x\r\ncontent-length: 10\r\n\r\nhi"[..],
        b"HTTP/1.1 500 x\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhi",
    ] {
        let mut s = dialled_open();
        s.ingest(&Example, resp).unwrap();
        s.ingest(&Example, b"").unwrap();
        let items = s.take();
        assert!(items.contains(&Item::Reset(1002)));
        assert!(items.contains(&Item::Close { abort: true }));
    }

    let mut s = dialled_open();
    let mut huge = format!(
        "HTTP/1.1 500 Err\r\ncontent-length: {}\r\n\r\n",
        HIGH_WATER + 1024
    )
    .into_bytes();
    huge.resize(huge.len() + HIGH_WATER + 1024, b'z');
    s.ingest(&Example, &huge).unwrap();
    assert!(s.more);
    s.take();
    s.timer(&Example).unwrap();
    assert!(!s.more);
    let items = s.take();
    assert!(items.contains(&Item::End));
}

#[test]
fn text_scan_handles_split_headers_fail_fast_utf8_and_protocol_breaks() {
    for payload_len in [0usize, 126, 65_536] {
        for masked in [false, true] {
            let mut scan = if masked {
                TextScan::masked()
            } else {
                TextScan::default()
            };
            let mut hdr = Vec::new();
            hdr.push(0x82);
            let m = if masked { 0x80 } else { 0x00 };
            if payload_len < 126 {
                hdr.push(m | payload_len as u8);
            } else if payload_len <= 0xffff {
                hdr.push(m | 126);
                hdr.extend_from_slice(&(payload_len as u16).to_be_bytes());
            } else {
                hdr.push(m | 127);
                hdr.extend_from_slice(&(payload_len as u64).to_be_bytes());
            }
            if masked {
                hdr.extend_from_slice(&[1, 2, 3, 4]);
            }
            for byte in hdr {
                scan.feed(&[byte]);
                assert!(!scan.bad && !scan.protocol_error);
                assert_eq!(scan.unjudged(), 0);
            }
        }
    }

    // Partial FIN=1 invalid UTF-8 fails fast mid-frame (Autobahn 6.4.3/6.4.4).
    let mut scan = TextScan::default();
    scan.feed(&[0x81, 10, b'o', b'k', 0xff, b'a']);
    assert!(scan.bad);
    assert_eq!(scan.unjudged(), 0);

    let mut scan = TextScan::default();
    scan.feed(&[0x01, 4, b'o', b'k', 0xff, b'a', 0x80, 1, b'z']);
    assert!(scan.bad);
    assert_eq!(scan.unjudged(), 3);

    let mut scan = TextScan::default();
    scan.feed(&[0x01, 2, 0xe2, 0x82]);
    assert!(!scan.bad);
    scan.feed(&[0x80, 0]);
    assert!(scan.bad);

    for hdr in [
        &[0xc1, 0x80, 1, 2, 3, 4][..],               // RSV1
        &[0x83, 0x80, 1, 2, 3, 4][..],               // reserved data opcode 3
        &[0x8b, 0x80, 1, 2, 3, 4][..],               // reserved control opcode 11
        &[0x80, 0x80, 1, 2, 3, 4][..],               // unexpected continuation
        &[0x09, 0x80, 1, 2, 3, 4][..],               // fragmented ping
        &[0x89, 0x80 | 126, 0, 126, 1, 2, 3, 4][..], // >125B ping
        &[0x81, 0x00][..],                           // unmasked client frame
    ] {
        let mut scan = TextScan::masked();
        let mut wire = hdr.to_vec();
        wire.extend_from_slice(b"tail");
        scan.feed(&wire);
        assert_eq!(scan.unjudged(), 4, "hdr {hdr:?}");
    }

    let mut scan = TextScan::default();
    scan.feed(&[0x01, 1, b'a', 0x81, 0, b'x']);
    assert_eq!(scan.unjudged(), 1);

    let mut scan = TextScan::masked();
    let close = frame(true, 8, &1005u16.to_be_bytes());
    let (a, b) = close.split_at(close.len() - 1);
    scan.feed(a);
    assert!(!scan.bad_close);
    scan.feed(b);
    assert!(scan.bad_close);

    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 8, &[0x03])).unwrap();
    assert!(s.take().contains(&Item::Reset(1002)));

    let mut s = accepted(0);
    let mut bad_reason = 1000u16.to_be_bytes().to_vec();
    bad_reason.extend_from_slice(b"\xff");
    s.ingest(&Example, &frame(true, 8, &bad_reason)).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::Reset(1007)) || items.contains(&Item::Reset(1002)));
}

#[test]
fn close_code_of_reset_emit_errors_queue_write_cut_compaction_and_split_100() {
    assert_eq!(close_code_of_reset(1001), CloseCode::Away);
    for disallowed in [999, 1005, 1006, 5000, u32::MAX] {
        assert_eq!(close_code_of_reset(disallowed), CloseCode::Error);
    }

    let mut s = accepted(0);
    assert_eq!(
        s.emit(&Example, 0x1000, 0, &[]).unwrap_err().code(),
        refused::R_INVALID
    );
    say(&mut s, b"");
    assert_eq!(wire_of(&s.take()), server_frame(1, b""));
    s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[b""])
        .unwrap();
    assert_eq!(wire_of(&s.take()), server_frame(2, b""));

    let mut s = Session::dialled(0);
    assert_eq!(
        s.emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[b"x"])
            .unwrap_err()
            .code(),
        refused::R_INVALID
    );
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.take();
    assert_eq!(
        s.emit(&Example, E_HEAD, 0, &[&dial_head()])
            .unwrap_err()
            .code(),
        refused::R_INVALID
    );
    s.emit(&Example, E_REFUSE, 403, &[b"no"]).unwrap();
    assert_eq!(
        s.take(),
        [Item::WireEnd {
            how: parts::END_FAILED,
            arg: 0
        }]
    );

    let mut q = Queue::default();
    q.write(vec![b'w'; PIECE + 5]);
    assert_eq!(q.items.len(), 1);
    assert_eq!(q.items[0].record_count(), 2);
    assert_eq!(
        q.items[0],
        Item::Staged {
            bytes: vec![b'w'; PIECE + 5],
            cursor: 0,
            payload_at: PIECE + 5,
            ended: false,
        }
    );

    let mut reason = vec![b'a'; REASON_MAX - 2];
    reason.extend_from_slice("\u{20ac}".as_bytes());
    let truncated = cut(&reason);
    assert_eq!(truncated.len(), REASON_MAX - 2);
    assert!(truncated.bytes().all(|b| b == b'a'));

    let mut s = accepted(0);
    let mut big_in = Vec::new();
    for m in 1..=7 {
        big_in.extend(marked(m));
    }
    s.ingest(&Example, &big_in).unwrap();
    assert_eq!(marks(&s.take()), [1, 2]);
    s.timer(&Example).unwrap();
    assert_eq!(marks(&s.take()), [3, 4]);
    s.timer(&Example).unwrap();
    assert_eq!(marks(&s.take()), [5, 6]);
    s.timer(&Example).unwrap();
    assert_eq!(marks(&s.take()), [7]);
    s.timer(&Example).unwrap();
    assert!(s.take().is_empty());

    let mut s = dialled_open();
    s.ingest(&Example, b"HTTP/1.1 100 Continue\r\n\r\n")
        .unwrap();
    assert!(s.take().is_empty());
    let mut rest = answer_101();
    rest.extend_from_slice(&server_frame(1, b"ok"));
    s.ingest(&Example, &rest).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::Body {
        flags: MSG_TEXT | MSG_FIN,
        bytes: Bytes::from_static(b"ok")
    }));
}

#[test]
fn queue_frame_drains_staged_buffer_without_copying_and_wipes_consumed_chunks() {
    use busbar_plugin_sdk::records::Fixed;

    let mut wire = Vec::with_capacity(4 + PIECE + 5);
    wire.extend_from_slice(&[0x82, 126, 0x80, 0x05]);
    wire.resize(4 + PIECE + 5, b'p');
    let ptr = wire.as_ptr();

    let mut q = Queue::default();
    q.frame(wire, PIECE + 5);
    assert_eq!(q.items.len(), 1, "staged buffer queued in place");
    assert!(q.has_multiple_records());
    assert_eq!(q.bytes, (4 + PIECE + 5) + 3 * RECORD_OVERHEAD);
    match &q.items[0] {
        Item::Staged {
            bytes,
            cursor,
            payload_at,
            ended,
        } => {
            assert_eq!(bytes.as_ptr(), ptr, "zero-copy ownership of staged buffer");
            assert_eq!(*cursor, 0);
            assert_eq!(*payload_at, 4);
            assert!(!*ended);
        }
        other => panic!("expected Item::Staged, got {other:?}"),
    }

    let mut buf = [0u8; 32];
    let mut out = Fixed::new(&mut buf);
    q.flush_into(&mut out);
    assert_wire_part(
        out.as_bytes(),
        STREAM,
        parts::WIRE_CONTROL,
        &[0x82, 126, 0x80, 0x05],
    );
    assert_eq!(q.items.len(), 1);
    assert_eq!(q.bytes, (PIECE + 5) + 2 * RECORD_OVERHEAD);
    match &q.items[0] {
        Item::Staged { bytes, cursor, .. } => {
            assert_eq!(*cursor, 4);
            assert!(
                bytes[..4].iter().all(|&b| b == 0),
                "consumed control bytes must be wiped immediately"
            );
        }
        other => panic!("expected Item::Staged, got {other:?}"),
    }

    let mut big_buf = vec![0u8; PIECE + 40];
    let mut out = Fixed::new(&mut big_buf);
    q.flush_into(&mut out);
    assert_wire_part(
        out.as_bytes(),
        STREAM,
        parts::WIRE_PAYLOAD,
        &vec![b'p'; PIECE],
    );
    assert_eq!(q.items.len(), 1);
    assert_eq!(q.bytes, 5 + RECORD_OVERHEAD);
    match &q.items[0] {
        Item::Staged { bytes, cursor, .. } => {
            assert_eq!(*cursor, 4 + PIECE);
            assert!(
                bytes[..4 + PIECE].iter().all(|&b| b == 0),
                "consumed payload chunk must be wiped immediately"
            );
        }
        other => panic!("expected Item::Staged, got {other:?}"),
    }

    let mut tail_buf = [0u8; 40];
    let mut out = Fixed::new(&mut tail_buf);
    q.flush_into(&mut out);
    assert_wire_part(out.as_bytes(), STREAM, parts::WIRE_PAYLOAD, &[b'p'; 5]);
    assert!(q.items.is_empty());
    assert_eq!(q.bytes, 0);
}

#[test]
fn paused_ingest_bounds_unread_preserves_unjudged_and_throttles_chunked_answered() {
    let mut s = accepted(0);
    let mut batch = [marked(1), marked(2), marked(3)].concat();
    let after = frame(true, 1, b"after");
    let close_and_trail = [frame(true, 8, &1000u16.to_be_bytes()), after.clone()].concat();
    batch.extend_from_slice(&close_and_trail);
    let taken = s.ingest(&Example, &batch).unwrap();
    assert!(s.more);
    assert_eq!(
        taken,
        batch.len() - after.len(),
        "unjudged trailing bytes behind close frame must remain untaken even while paused"
    );

    let mut s_unlim = accepted(0);
    let warmup = [marked(1), marked(2)].concat();
    assert_eq!(s_unlim.ingest(&Example, &warmup).unwrap(), warmup.len());
    assert!(s_unlim.more);
    let valid_over_1m = frame(true, 2, &vec![b'x'; HIGH_WATER + 64 * 1024]);
    assert_eq!(
        s_unlim.ingest(&Example, &valid_over_1m).unwrap(),
        valid_over_1m.len()
    );
    assert!(!s_unlim.take().contains(&Item::Reset(1008)));

    let mut s_cap = accepted(HIGH_WATER);
    assert_eq!(s_cap.ingest(&Example, &warmup).unwrap(), warmup.len());
    assert!(s_cap.more);
    let overflow = frame(true, 2, &vec![b'x'; HIGH_WATER + 64 * 1024]);
    let over_taken = s_cap.ingest(&Example, &overflow).unwrap();
    assert!(over_taken < overflow.len());
    let items = s_cap.take();
    assert!(items.contains(&Item::Reset(1008)));

    let mut s = accepted(HIGH_WATER);
    let mut big = [marked(1), marked(2), marked(3)].concat();
    big.extend(frame(true, 2, &vec![b'x'; HIGH_WATER + 64 * 1024]));
    let taken = s.ingest(&Example, &big).unwrap();
    assert!(taken < big.len());
    let items = s.take();
    assert!(items.contains(&Item::Reset(1008)));

    let mut s_bad = accepted(HIGH_WATER);
    assert_eq!(s_bad.ingest(&Example, &warmup).unwrap(), warmup.len());
    assert!(s_bad.more);
    let mut bad_over = frame(true, 2, &vec![b'x'; HIGH_WATER + 64 * 1024]);
    let bad_frag = frame(false, 1, &[0xff, b'a', b'b']);
    bad_over.extend_from_slice(&bad_frag);
    let bad_taken = s_bad.ingest(&Example, &bad_over).unwrap();
    assert_eq!(bad_taken, 0);
    assert!(s_bad.take().contains(&Item::Reset(1007)));

    let mut s_proto = accepted(HIGH_WATER);
    assert_eq!(s_proto.ingest(&Example, &warmup).unwrap(), warmup.len());
    assert!(s_proto.more);
    let mut proto_over = frame(true, 2, &vec![b'x'; HIGH_WATER + 64 * 1024]);
    let mut non_minimal_16 = vec![0x81, 0x80 | 126];
    non_minimal_16.extend_from_slice(&5u16.to_be_bytes());
    non_minimal_16.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    non_minimal_16.extend_from_slice(&[
        b'h' ^ 0x37,
        b'e' ^ 0xfa,
        b'l' ^ 0x21,
        b'l' ^ 0x3d,
        b'o' ^ 0x37,
    ]);
    proto_over.extend_from_slice(&non_minimal_16);
    assert_eq!(s_proto.ingest(&Example, &proto_over).unwrap(), 0);
    assert!(s_proto.take().contains(&Item::Reset(1002)));

    let mut s_close_trail = accepted(0);
    let pre = frame(true, 1, b"ok");
    let close_f = frame(true, 8, &1000u16.to_be_bytes());
    let big_trail = vec![b't'; 200 * 1024];
    let mut combo = Vec::new();
    combo.extend_from_slice(&pre);
    combo.extend_from_slice(&close_f);
    combo.extend_from_slice(&big_trail);
    let combo_taken = s_close_trail.ingest(&Example, &combo).unwrap();
    assert_eq!(combo_taken, pre.len() + close_f.len());

    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.take();
    let half = HIGH_WATER / 2 + 1024;
    let chunk = format!("{half:x}\r\n{}\r\n", "z".repeat(half));
    let mut chunked_wire = b"HTTP/1.1 500 Err\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
    chunked_wire.extend_from_slice(chunk.as_bytes());
    chunked_wire.extend_from_slice(chunk.as_bytes());
    chunked_wire.extend_from_slice(b"0\r\n\r\n");
    s.ingest(&Example, &chunked_wire).unwrap();
    assert!(s.more, "chunked answered response must pause at HIGH_WATER");
    s.take();
    s.timer(&Example).unwrap();
    assert!(!s.more);
    assert!(s.take().contains(&Item::End));

    let mut s = Session::dialled(0);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.take();
    let mut first = format!(
        "HTTP/1.1 500 Err\r\ncontent-length: {}\r\n\r\n",
        HIGH_WATER + 1024
    )
    .into_bytes();
    first.resize(first.len() + HIGH_WATER + 1024, b'z');
    s.ingest(&Example, &first).unwrap();
    assert!(s.more);
    let extra = vec![b'y'; HIGH_WATER];
    assert_eq!(s.ingest(&Example, &extra).unwrap(), 0);
    let items = s.take();
    assert!(items.contains(&Item::Reset(1008)));
}

#[test]
fn queue_write_stages_large_control_wire_without_copying_chunks() {
    let mut q = Queue::default();
    let wire = vec![0x5a_u8; PIECE * 2 + 17];
    let src_ptr = wire.as_ptr();
    q.write(wire);
    assert_eq!(
        q.items.len(),
        1,
        "oversize control wire must be staged as one Item::Staged without chunk copying"
    );
    match q.items.front() {
        Some(Item::Staged {
            bytes,
            cursor,
            payload_at,
            ended,
        }) => {
            assert_eq!(
                bytes.as_ptr(),
                src_ptr,
                "staged buffer must reuse original allocation"
            );
            assert_eq!(*cursor, 0);
            assert_eq!(*payload_at, PIECE * 2 + 17);
            assert!(!ended);
        }
        other => panic!("expected Item::Staged, got {other:?}"),
    }
}

#[test]
fn mask_stock_is_send_yields_independent_masks_and_fails_closed_when_exhausted() {
    fn assert_send<T: Send>() {}
    assert_send::<MaskStock>();
    assert_send::<Session>();

    let remaining = Arc::new(AtomicUsize::new(8));
    let mut stock = MaskStock {
        bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
        at: 0,
        remaining: Arc::clone(&remaining),
    };
    let mut a = [0_u8; 4];
    let mut b = [0_u8; 4];
    stock.fill(&mut a).unwrap();
    assert_eq!(a, [1, 2, 3, 4]);
    assert_eq!(remaining.load(Ordering::Acquire), 4);
    assert_eq!(&stock.bytes[..4], &[0, 0, 0, 0]);

    stock.fill(&mut b).unwrap();
    assert_eq!(b, [5, 6, 7, 8]);
    assert_ne!(a, b);
    assert_eq!(remaining.load(Ordering::Acquire), 0);
    assert_eq!(&stock.bytes[4..8], &[0, 0, 0, 0]);

    let mut c = [0xff_u8; 4];
    assert!(
        stock.fill(&mut c).is_err(),
        "exhausted MaskStock must fail closed"
    );
    assert_eq!(c, [0xff_u8; 4]);
}

#[test]
fn bit_31_of_a_terminal_is_no_private_flag_and_the_close_goes_out_at_once() {
    for (terminal, arg, code, how) in [
        (E_END, 0, 1000, parts::END_FLUSH),
        (piece::RESET, 0, 1011, parts::END_FAILED),
        (E_REFUSE, 503 | E_REFUSE_HEAD_SENT, 1011, parts::END_FLUSH),
    ] {
        let mut s = accepted(0);
        s.emit(&Example, terminal, arg | (1 << 31), &[b"refused"])
            .unwrap();
        let items = s.take();
        assert_eq!(close_code(&items), Some(code), "terminal {terminal}");
        assert_eq!(items.last(), Some(&Item::WireEnd { how, arg: 0 }));
    }
}

/// A frame header stating `len` (over 65535) in the 8-byte form.
fn long_header(first: u8, masked: bool, len: usize) -> Vec<u8> {
    let mut header = vec![first, if masked { 0xff } else { 0x7f }];
    header.extend_from_slice(&(len as u64).to_be_bytes());
    if masked {
        header.extend_from_slice(&[0x37, 0xfa, 0x21, 0x3d]);
    }
    header
}

#[test]
fn a_break_whose_payload_is_still_arriving_fails_with_1002_in_one_answer() {
    let partial = [0x55; 400];
    for (open_message, first, masked) in [
        (false, 0xc2, true),  // RSV1
        (false, 0x82, false), // unmasked client frame
        (false, 0x09, true),  // fragmented ping
        (false, 0x89, true),  // ping over 125 bytes
        (false, 0x80, true),  // unexpected continuation
        (true, 0x81, true),   // a new message inside a message
    ] {
        let header = long_header(first, masked, 100_000);
        let mut input = frame(true, 1, b"ok");
        if open_message {
            input.extend(frame(false, 1, b"a"));
        }
        input.extend_from_slice(&header);
        let judged = input.len();
        input.extend_from_slice(&partial);

        let mut s = accepted(0);
        assert_eq!(s.ingest(&Example, &input).unwrap(), judged, "{first:#x}");
        let items = s.take();
        assert!(
            matches!(items.first(), Some(Item::Body { bytes, .. }) if bytes.as_ref() == b"ok"),
            "the message ahead is delivered: {items:?}"
        );
        assert_eq!(close_code(&items), Some(1002), "{first:#x}");
        assert!(items.contains(&Item::Reset(1002)));
        assert!(items.contains(&Item::Close { abort: false }));
        assert_eq!(s.ingest(&Example, &partial).unwrap(), partial.len());
        assert!(s.take().is_empty());

        let mut split = accepted(0);
        let (a, b) = header.split_at(5);
        if open_message {
            split.ingest(&Example, &frame(false, 1, b"a")).unwrap();
        }
        assert_eq!(split.ingest(&Example, a).unwrap(), a.len());
        let rest = [b, &partial].concat();
        assert_eq!(split.ingest(&Example, &rest).unwrap(), b.len());
        assert!(split.take().contains(&Item::Reset(1002)));
    }

    let mut s = accepted(1000);
    s.ingest(&Example, &long_header(0xc2, true, 100_000))
        .unwrap();
    assert!(
        s.take().contains(&Item::Reset(1009)),
        "a length over the ceiling still fails with 1009"
    );
}

#[test]
fn input_behind_a_verdict_is_never_answered_taken_zero_twice() {
    use busbar_plugin_sdk::records::{Fixed, Records};
    use busbar_plugin_sdk::transport as abi;

    const LEN: usize = 3 << 20;
    let message = frame(true, 2, &vec![b'x'; LEN]);
    let mut buf = vec![0_u8; 1 << 20];
    for (verdict, reset) in [
        (frame(true, 8, &1000u16.to_be_bytes()), None),
        (frame(false, 1, b"\xffa"), Some(1007)),
        (server_frame(2, b""), Some(1002)),
    ] {
        let mut s = accepted(0);
        let mut held = [message.as_slice(), &verdict, b"z"].concat();
        let (mut delivered, mut code, mut closed, mut zeros) = (0, None, false, 0);
        for _ in 0..16 {
            let mut out = Fixed::new(&mut buf);
            if held.is_empty() {
                crate::timer_into(&Example, || 1, &mut s, &mut out).unwrap();
            } else {
                crate::ingest_into(&Example, || 1, &mut s, &held, &mut out).unwrap();
            }
            let mut taken = 0;
            for rec in Records::new(out.as_bytes()).map(|r| r.expect("well framed")) {
                match rec.tag {
                    0x0121 => taken = u32::from_le_bytes(rec.body[..4].try_into().unwrap()),
                    abi::tag::STREAM_BODY => {
                        delivered += rec.pod_tail::<abi::StreamBody>().unwrap().1.len();
                    }
                    abi::tag::STREAM_RESET => {
                        code = Some(rec.pod::<abi::StreamReset>().unwrap().code);
                    }
                    abi::tag::CLOSE => closed = true,
                    _ => {}
                }
            }
            if !held.is_empty() {
                zeros = if taken == 0 { zeros + 1 } else { 0 };
                assert!(zeros < 2, "TAKEN 0 twice in a row, reset {reset:?}");
            }
            held.drain(..taken as usize);
            if closed {
                break;
            }
        }
        assert!(closed, "the session ends, reset {reset:?}");
        assert_eq!(delivered, LEN, "the message ahead arrives whole");
        assert_eq!(code, reset);
    }
}

#[test]
fn a_dialled_backlog_is_not_cut_off_by_bytes_behind_its_end() {
    const LEN: usize = 2 << 20;
    let close = server_frame(8, &1000u16.to_be_bytes());
    let mut message = long_header(0x82, false, LEN);
    message.resize(message.len() + LEN, b'x');

    let mut s = dialled_open();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    let input = [message.as_slice(), &close, b"z"].concat();
    assert_eq!(s.ingest(&Example, &input).unwrap(), input.len());
    s.take();
    s.timer(&Example).unwrap();
    assert!(s.take().contains(&Item::End));

    let mut s = dialled_open();
    let mut answer =
        format!("HTTP/1.1 403 Forbidden\r\ncontent-length: {LEN}\r\n\r\n").into_bytes();
    answer.resize(answer.len() + LEN, b'x');
    answer.push(b'z');
    assert_eq!(s.ingest(&Example, &answer).unwrap(), answer.len());

    // With nothing held back, the far end's residue is still stated to core.
    let mut s = dialled_open();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    let input = [server_frame(1, b"hi").as_slice(), &close, b"z"].concat();
    assert_eq!(s.ingest(&Example, &input).unwrap(), input.len() - 1);
}

/// The connection bytes and the CLOSE records of one answer.
fn wire_and_closes(answer: &[u8]) -> (Vec<u8>, Vec<u32>) {
    use busbar_plugin_sdk::transport as abi;
    let (mut wire, mut closes) = (Vec::new(), Vec::new());
    for rec in busbar_plugin_sdk::records::Records::new(answer).map(|r| r.expect("well framed")) {
        if rec.tag == abi::tag::WIRE_PART {
            wire.extend_from_slice(rec.pod_tail::<abi::WirePart>().unwrap().1);
        } else if rec.tag == abi::tag::CLOSE {
            closes.push(rec.pod::<abi::CloseRec>().unwrap().how);
        }
    }
    (wire, closes)
}

#[test]
fn a_core_close_over_one_answer_ends_on_a_whole_frame_or_aborts() {
    use busbar_plugin_sdk::records::Fixed;

    fn send(s: &mut Session, payload: &[u8]) {
        s.emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[payload])
            .unwrap();
    }
    fn one_answer(s: &mut Session) -> (Vec<u8>, Vec<u32>) {
        let mut buf = vec![0_u8; 1 << 20];
        let mut out = Fixed::new(&mut buf);
        s.flush_with(|| 1, &mut out);
        wire_and_closes(out.as_bytes())
    }
    fn drain(s: &mut Session) -> (Vec<u8>, Vec<u32>) {
        s.emit(&Example, E_CLOSE, CR_DRAIN, &[]).unwrap();
        let mut buf = vec![0_u8; 1 << 20];
        let mut out = Fixed::new(&mut buf);
        s.flush_close(&mut out);
        wire_and_closes(out.as_bytes())
    }
    let big = vec![b'x'; 5 << 20];
    let goodbye = server_frame(8, &1012u16.to_be_bytes());

    // Messages that have not started give way to the close frame, none out of order.
    let mut s = accepted(0);
    send(&mut s, b"one");
    send(&mut s, &big);
    send(&mut s, b"two");
    let expected = [server_frame(2, b"one"), goodbye.clone()].concat();
    assert_eq!(drain(&mut s), (expected, vec![]));

    // The frame in progress cannot end in this answer.
    let mut s = accepted(0);
    send(&mut s, &big);
    one_answer(&mut s);
    assert_eq!(drain(&mut s), (vec![], vec![close::ABORT]));

    // The frame in progress can.
    let mut s = accepted(0);
    let half = &big[..3 << 19];
    send(&mut s, half);
    let (mut wire, _) = one_answer(&mut s);
    let (rest, closes) = drain(&mut s);
    wire.extend(rest);
    let mut expected = long_header(0x82, false, half.len());
    expected.extend_from_slice(half);
    expected.extend_from_slice(&goodbye);
    assert!(wire == expected, "the frame ends before the close frame");
    assert!(closes.is_empty());

    // The stream's own close frame, already queued, is the one that goes out.
    let mut s = accepted(0);
    send(&mut s, &big);
    s.emit(&Example, E_END, 0, &[]).unwrap();
    let normal = server_frame(8, &1000u16.to_be_bytes());
    assert_eq!(drain(&mut s), (normal, vec![]));
}

#[test]
fn many_small_records_fit_the_answer_they_were_weighed_for_without_a_wake() {
    let mut s = accepted(0);
    s.ingest(&Example, &frame(true, 2, b"").repeat(200))
        .unwrap();
    assert_eq!(s.queue.items.len(), 200);
    let weight = s.queue.bytes;
    let mut out = Reply::new();
    s.flush_with(|| panic!("no wake is asked for"), &mut out);
    assert!(s.queue.items.is_empty());
    assert!(out.as_bytes().len() <= weight);
}

#[test]
fn a_drained_frame_buffer_is_reused_up_to_its_cap() {
    for (first, reused) in [(16 << 10, true), (1 << 20, false)] {
        let mut s = accepted(0);
        s.emit(
            &Example,
            E_BODY,
            MSG_BINARY | MSG_FIN,
            &[&vec![b'x'; first]],
        )
        .unwrap();
        s.flush_with(|| 1, &mut Reply::new());
        assert!(s.queue.items.is_empty());
        say(&mut s, b"next");
        let Some(Item::Staged { bytes, .. }) = s.queue.items.front() else {
            panic!("a staged frame");
        };
        assert_eq!(bytes.capacity() >= first, reused, "after {first} bytes");
        assert_eq!(wire_of(&s.take()), server_frame(1, b"next"));
    }
}

#[test]
fn oversized_upstream_response_head_is_refused_with_limit() {
    let mut s = dialled_open();
    let mut head = Vec::from(&b"HTTP/1.1 500 Err\r\n"[..]);
    for _ in 0..11_000 {
        head.extend_from_slice(b"a:\n");
    }
    head.extend_from_slice(b"a:\r\n\r\n");
    let err = s.ingest(&Example, &head).unwrap_err();
    assert_eq!(err.code(), failed::F_LIMIT);
    assert!(s.take().is_empty());
}

#[test]
fn refused_outbound_message_marks_subsequent_end_as_failed() {
    let mut s = accepted(4);
    let err = s
        .emit(&Example, E_BODY, MSG_BINARY | MSG_FIN, &[b"12345"])
        .unwrap_err();
    assert_eq!(err.code(), failed::F_LIMIT);
    s.emit(&Example, E_END, 0, &[]).unwrap();
    let items = s.take();
    assert!(items.contains(&Item::WireEnd {
        how: parts::END_FAILED,
        arg: 0,
    }));
}

fn client(max: usize) -> Session {
    let mut s = Session::dialled_with(max, false);
    s.emit(&Example, E_HEAD, 0, &[&dial_head()]).unwrap();
    s.ingest(&Example, &answer_101()).unwrap();
    s.take();
    s
}

fn outbound_state(s: &Session) -> (bool, usize) {
    let State::Open(open) = &s.state else {
        panic!("still open")
    };
    (open.in_message, open.message.capacity())
}

#[test]
fn a_single_piece_goes_out_byte_for_byte_as_the_accumulated_message() {
    for open in [accepted as fn(usize) -> Session, client] {
        for kind in [MSG_TEXT, MSG_BINARY] {
            for len in [0, 1, 125, 126, PIECE, PIECE + 1, 65_535, 65_536] {
                let payload = vec![b'a'; len];
                let (mut single, mut gathered) = (open(0), open(0));
                single
                    .emit(&Example, E_BODY, kind | MSG_FIN, &[&payload])
                    .unwrap();
                gathered.emit(&Example, E_BODY, kind, &[b""]).unwrap();
                assert!(outbound_state(&gathered).0, "the second path accumulates");
                gathered
                    .emit(&Example, E_BODY, kind | MSG_FIN, &[&payload])
                    .unwrap();
                assert_eq!(outbound_state(&single), (false, 0));
                assert_eq!(single.queue.bytes, gathered.queue.bytes, "{len} bytes");
                assert_eq!(
                    (single.given, single.payload_out),
                    (gathered.given, gathered.payload_out)
                );
                assert_eq!(single.payload_out, len as u64);
                assert!(single.take() == gathered.take(), "{len} bytes differ");
            }
        }
    }
}

#[test]
fn single_pieces_keep_their_order_and_each_draws_a_fresh_mask() {
    let mut s = client(0);
    say(&mut s, b"one");
    s.emit(&Example, E_BODY, MSG_TEXT, &[b"t"]).unwrap();
    say(&mut s, b"wo");
    say(&mut s, b"three");
    let wire = wire_of(&s.take());
    let (first, payload) = read_masked(&wire);
    assert_eq!(payload, b"one");
    let (second, payload) = read_masked(&wire[9..]);
    assert_eq!(payload, b"two");
    let (third, payload) = read_masked(&wire[18..]);
    assert_eq!(payload, b"three");
    assert_eq!(wire.len(), 18 + 11, "three whole frames");
    assert!(first != second && second != third && first != third);
}

#[test]
fn a_piece_behind_an_empty_first_fragment_is_judged_by_that_fragments_kind() {
    let mut s = accepted(0);
    s.emit(&Example, E_BODY, MSG_TEXT, &[b""]).unwrap();
    assert_eq!(outbound_state(&s), (true, 0), "in a message, nothing held");
    let fail = s.emit(&Example, E_BODY, MSG_FIN, &[b"\xff"]).unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID, "the message is text");
    assert!(s.take().is_empty());

    s.emit(&Example, E_BODY, MSG_BINARY, &[b""]).unwrap();
    s.emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[b"\xff"])
        .unwrap();
    assert_eq!(wire_of(&s.take()), server_frame(2, b"\xff"), "binary");
}

#[test]
fn a_single_piece_is_held_to_the_message_ceiling_exactly() {
    for open in [accepted as fn(usize) -> Session, client] {
        for kind in [MSG_TEXT, MSG_BINARY] {
            let mut s = open(4);
            s.emit(&Example, E_BODY, kind | MSG_FIN, &[b"four"])
                .unwrap();
            assert!(!s.take().is_empty(), "at the ceiling");
            let fail = s
                .emit(&Example, E_BODY, kind | MSG_FIN, &[b"fives"])
                .unwrap_err();
            assert_eq!(fail.code(), failed::F_LIMIT, "one over");
            assert!(s.take().is_empty());
            assert_eq!(outbound_state(&s), (false, 0));
            s.emit(&Example, E_BODY, kind | MSG_FIN, &[b"four"])
                .unwrap();
            assert!(!s.take().is_empty(), "the next message still goes out");
        }
    }
}

#[test]
fn a_single_text_piece_that_is_not_utf8_leaves_the_session_as_it_was() {
    for bad in [&b"\xff"[..], b"ok\xe2\x82", b"\xed\xa0\x80"] {
        let mut s = accepted(0);
        let fail = s
            .emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[bad])
            .unwrap_err();
        assert_eq!(fail.code(), refused::R_INVALID, "{bad:?}");
        assert!(s.take().is_empty(), "{bad:?}");
        assert_eq!(outbound_state(&s), (false, 0));
        assert_eq!(s.payload_out, 0);
        say(&mut s, b"ok");
        assert_eq!(wire_of(&s.take()), server_frame(1, b"ok"));
    }
}

#[test]
fn a_single_piece_after_our_close_is_dropped_unjudged() {
    let mut s = accepted(4);
    s.emit(&Example, E_REFUSE, 503, &[b"no"]).unwrap();
    assert!(close_code(&s.take()).is_some());
    let given = s.given;
    for late in [&b"late"[..], b"over the ceiling", b"\xff"] {
        s.emit(&Example, E_BODY, MSG_TEXT | MSG_FIN, &[late])
            .unwrap();
    }
    assert!(s.take().is_empty(), "nothing follows the close frame");
    assert_eq!((s.given, s.payload_out), (given, 0));
}

#[test]
fn single_pieces_before_the_101_are_owned_and_go_out_first() {
    let mut s = dialled_open();
    let mut lent = b"one".to_vec();
    say(&mut s, &lent);
    lent.fill(b'x');
    say(&mut s, b"two");
    assert!(s.take().is_empty(), "nothing goes out before the 101");
    let State::Dialling(dial) = &s.state else {
        panic!("still dialling")
    };
    assert_eq!((dial.held.len(), dial.held_bytes), (2, 6));
    s.ingest(&Example, &answer_101()).unwrap();
    say(&mut s, b"six");
    let wire = wire_of(&s.take());
    let payloads: Vec<Vec<u8>> = wire.chunks(9).map(|f| read_masked(f).1).collect();
    assert_eq!(payloads, [b"one", b"two", b"six"]);
}
