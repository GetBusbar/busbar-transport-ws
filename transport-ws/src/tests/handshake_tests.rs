// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The opening handshake, both ends, over plain bytes: RFC 6455 section 1.3's own example key and accept.

use std::collections::VecDeque;

use busbar_plugin_sdk::codec::base64_decode;
use busbar_plugin_sdk::http1::{
    chunked, content_length, read_response_head, BadFraming, Dechunk, CHUNK_LINE_MAX,
    RESPONSE_HEAD_MAX,
};
use busbar_plugin_sdk::records::{tag, Reply, U32Rec, Writer};

use super::*;

/// The upgrade reader over a head's bytes.
fn read_upgrade(head: &[u8]) -> Result<Upgrade<'_>, Refuse> {
    super::read_upgrade(Head::of(head))
}

/// RFC 6455 section 1.3's example key, and the accept it derives.
pub(crate) const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
pub(crate) const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// An accepted upgrade's head records: the request (`lines` after the method, path and host), H_STATUS(101), and
/// the response lines core supplied (`respond`).
pub(crate) fn head(lines: &[(&str, &str)], respond: &[(&str, &str)]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/echo").unwrap();
    r.put_text(tag::H_AUTHORITY, "svc.test").unwrap();
    for (name, value) in lines {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    for (name, value) in respond {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.as_bytes().to_vec()
}

/// The request lines of a good upgrade.
pub(crate) fn good() -> Vec<(&'static str, &'static str)> {
    vec![
        ("host", "svc.test"),
        ("upgrade", "websocket"),
        ("connection", "keep-alive, Upgrade"),
        ("sec-websocket-key", KEY),
        ("sec-websocket-version", "13"),
    ]
}

fn without(name: &str) -> Vec<(&'static str, &'static str)> {
    good().into_iter().filter(|(n, _)| *n != name).collect()
}

#[test]
fn a_good_upgrade_is_read_with_its_key_and_the_supplied_lines() {
    let mut lines = good();
    lines.push(("Sec-WebSocket-Protocol", "one"));
    lines.push(("sec-websocket-protocol", "two, chat\t"));
    let bytes = head(&lines, &[("sec-websocket-protocol", "chat")]);
    let upgrade = read_upgrade(&bytes).expect("a good upgrade");
    assert_eq!(&upgrade.key[..], KEY.as_bytes());
    assert_eq!(upgrade.respond, [("sec-websocket-protocol", &b"chat"[..])]);
}

#[test]
fn the_101_can_select_only_one_offered_protocol() {
    let mut lines = good();
    let chat = ("sec-websocket-protocol", "chat");
    assert!(read_upgrade(&head(&lines, &[chat])).is_err());
    lines.push(("sec-websocket-protocol", "chat, other, bad token"));
    for value in ["Chat", "unknown", "chat, other", "", "bad token"] {
        assert!(read_upgrade(&head(&lines, &[("Sec-WebSocket-Protocol", value)])).is_err());
    }
    assert!(read_upgrade(&head(&lines, &[chat, ("Sec-WebSocket-Protocol", "other")])).is_err());
    assert!(read_upgrade(&head(&lines, &[])).is_ok());
}

#[test]
fn the_supplied_lines_cannot_make_the_101_state_the_handshakes_own_lines() {
    let bytes = head(
        &good(),
        &[
            ("connection", "close"),
            ("sec-websocket-accept", "x"),
            ("content-length", "5"),
            ("x-room", "7"),
        ],
    );
    let upgrade = read_upgrade(&bytes).expect("a good upgrade");
    assert_eq!(upgrade.respond, [("x-room", &b"7"[..])]);
}

#[test]
fn a_missing_or_wrong_version_is_the_version_refusal() {
    assert_eq!(
        read_upgrade(&head(&without("sec-websocket-version"), &[])).unwrap_err(),
        Refuse::Version
    );
    let mut lines = without("sec-websocket-version");
    lines.push(("sec-websocket-version", "8"));
    assert_eq!(
        read_upgrade(&head(&lines, &[])).unwrap_err(),
        Refuse::Version
    );
}

#[test]
fn a_malformed_missing_or_repeated_key_is_refused() {
    for key in [
        "short",
        "dGhlIHNhbXBsZSBub25jZQ=",
        "dGhlIHNhbXBsZSBub25jZQ!=",
        // 24 characters ending in `==`, but the last one carries bits a 16-byte key does not have.
        "dGhlIHNhbXBsZSBub25jZR==",
        "=dGhlIHNhbXBsZSBub25jZQ=",
    ] {
        let mut lines = without("sec-websocket-key");
        lines.push(("sec-websocket-key", key));
        assert!(matches!(
            read_upgrade(&head(&lines, &[])),
            Err(Refuse::Invalid(_))
        ));
    }
    assert!(matches!(
        read_upgrade(&head(&without("sec-websocket-key"), &[])),
        Err(Refuse::Invalid(_))
    ));
    let mut twice = good();
    twice.push(("sec-websocket-key", KEY));
    assert!(matches!(
        read_upgrade(&head(&twice, &[])),
        Err(Refuse::Invalid(_))
    ));
}

#[test]
fn an_opening_that_is_not_a_websocket_upgrade_is_refused() {
    assert!(matches!(
        read_upgrade(&head(&without("upgrade"), &[])),
        Err(Refuse::Invalid(_))
    ));
    assert!(matches!(
        read_upgrade(&head(&without("connection"), &[])),
        Err(Refuse::Invalid(_))
    ));
    let mut lines = without("upgrade");
    lines.push(("upgrade", "h2c"));
    assert!(matches!(
        read_upgrade(&head(&lines, &[])),
        Err(Refuse::Invalid(_))
    ));
}

#[test]
fn a_committed_status_other_than_101_is_refused() {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_AUTHORITY, "svc.test").unwrap();
    r.put_pod(tag::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    assert!(matches!(
        read_upgrade(r.as_bytes()),
        Err(Refuse::Invalid(_))
    ));
}

#[test]
fn the_accept_is_the_base64_sha1_of_the_key_and_the_guid() {
    // The digest of `KEY` + GUID is RFC 6455's example answer; the transport only encodes what the host computed.
    let digest = base64_decode(ACCEPT.as_bytes())
        .unwrap()
        .as_slice()
        .try_into()
        .unwrap();
    let input = accept_input(KEY.as_bytes().try_into().unwrap());
    assert_eq!(&accept_value(&digest)[..], ACCEPT.as_bytes());
    assert_eq!(&input[..KEY_TEXT_LEN], KEY.as_bytes());
    assert!(input.ends_with(b"5AB0DC85B11"));
}

#[test]
fn the_101_states_its_own_lines_then_the_supplied_ones() {
    let wire = response(ACCEPT.as_bytes(), &[("sec-websocket-protocol", b"chat")]);
    assert_eq!(
        wire,
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: chat\r\n\r\n"
        )
        .into_bytes()
    );
}

/// A dialled head: path, authority, then `pairs`.
fn dial_head(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws?name=x").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    for (name, value) in pairs {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.as_bytes().to_vec()
}

#[test]
fn a_dialled_request_adds_exactly_the_four_handshake_lines() {
    let (wire, offered) = request_flat(
        &dial_head(&[
            ("authorization", "Bearer t"),
            ("sec-websocket-protocol", "sub-a, other"),
        ]),
        KEY,
    )
    .expect("a request");
    assert_eq!(offered, ["sub-a", "other"]);
    assert_eq!(
        String::from_utf8(wire).unwrap(),
        format!(
            "GET /ws?name=x HTTP/1.1\r\nhost: api.test\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: {KEY}\r\nauthorization: Bearer t\r\nsec-websocket-protocol: sub-a, other\r\n\r\n"
        )
    );
}

#[test]
fn a_handshake_line_in_the_head_is_not_written_twice() {
    let (wire, _) = request_flat(
        &dial_head(&[
            ("sec-websocket-key", "forged"),
            ("Upgrade", "x"),
            ("x-a", "1"),
        ]),
        KEY,
    )
    .expect("a request");
    let text = String::from_utf8(wire).unwrap();
    assert_eq!(text.matches("sec-websocket-key").count(), 1);
    assert!(!text.contains("forged") && !text.contains("upgrade: x"));
    assert!(text.contains("x-a: 1\r\n"));
}

#[test]
fn a_dialled_head_with_a_line_break_is_refused() {
    let bad = dial_head(&[("x-a", "1\r\nx-b: 2")]);
    assert!(request_flat(&bad, KEY).is_err());
}

#[test]
fn an_answer_is_read_once_its_head_is_whole() {
    let wire = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x00";
    assert!(read_response_head(&wire[..30], 0).unwrap().is_none());
    let answer = read_response_head(wire, 27).unwrap().expect("whole");
    assert_eq!(answer.status, 101);
    assert_eq!(&wire[answer.head_len..], b"\x81\x00");
    check_switch(&answer, ACCEPT.as_bytes(), &[] as &[&str]).expect("a good 101");
    assert!(check_switch(&answer, b"other", &[] as &[&str]).is_err());
}

#[test]
fn a_101_that_names_an_extension_nobody_offered_is_refused() {
    let wire = format!(
        "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-extensions: permessage-deflate\r\n\r\n"
    );
    let answer = read_response_head(wire.as_bytes(), 0).unwrap().unwrap();
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &[] as &[&str]).is_err());
}

#[test]
fn a_dial_asking_for_an_extension_is_refused_and_a_selected_subprotocol_must_have_been_offered() {
    assert!(request_flat(
        &dial_head(&[("sec-websocket-extensions", "permessage-deflate")]),
        KEY
    )
    .is_err());
    let wire = format!(
        "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: sub-a\r\n\r\n"
    );
    let answer = read_response_head(wire.as_bytes(), 0).unwrap().unwrap();
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &["sub-a".to_owned()]).is_ok());
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &["other".to_owned()]).is_err());
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &[] as &[&str]).is_err());
}

#[test]
fn a_malformed_answer_head_is_an_error_not_a_wait() {
    assert!(read_response_head(b"SMTP/1.1 220 hi\r\n\r\n", 0).is_err());
    assert!(read_response_head(b"HTTP/1.1 20 x\r\n\r\n", 0).is_err());
    assert!(read_response_head(b"HTTP/1.1 200 x\r\nno colon\r\n\r\n", 0).is_err());
    assert!(read_response_head(&vec![b'a'; RESPONSE_HEAD_MAX + 1], 0).is_err());
}

#[test]
fn an_answers_body_framing_is_its_declared_length_or_one_chunked_coding() {
    let a = read_response_head(b"HTTP/1.1 403 x\r\ncontent-length: 5, 5\r\n\r\n", 0)
        .unwrap()
        .unwrap();
    assert_eq!(content_length(&a), Ok(Some(5)));
    let a = read_response_head(
        b"HTTP/1.1 403 x\r\ncontent-length: 5\r\ncontent-length: 6\r\n\r\n",
        0,
    )
    .unwrap()
    .unwrap();
    assert_eq!(content_length(&a), Err(BadFraming));
    let a = read_response_head(b"HTTP/1.1 403 x\r\ntransfer-encoding: chunked\r\n\r\n", 0)
        .unwrap()
        .unwrap();
    assert_eq!(chunked(&a), Ok(true));
    let a = read_response_head(
        b"HTTP/1.1 403 x\r\ntransfer-encoding: gzip, chunked\r\n\r\n",
        0,
    )
    .unwrap()
    .unwrap();
    assert_eq!(chunked(&a), Err(BadFraming));
}

#[test]
fn a_chunked_body_is_decoded_across_feeds() {
    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"5\r\nhel".iter().copied().collect();
    let mut body = Vec::new();
    assert_eq!(decoder.feed(&mut inbound, &mut body), None);
    inbound.extend(b"lo\r\n0\r\nx: y\r\n\r\n");
    assert_eq!(decoder.feed(&mut inbound, &mut body), Some(true));
    assert_eq!(body, b"hello");
}

#[test]
fn a_malformed_chunk_size_ends_the_body_unwhole() {
    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"zz\r\n".iter().copied().collect();
    assert_eq!(decoder.feed(&mut inbound, &mut Vec::new()), Some(false));
}

#[test]
fn a_whole_answer_head_over_the_limit_is_refused_too() {
    let mut wire = b"HTTP/1.1 403 x\r\nx-pad: ".to_vec();
    wire.resize(RESPONSE_HEAD_MAX + 1, b'a');
    wire.extend_from_slice(b"\r\n\r\n");
    assert!(read_response_head(&wire, 0).is_err());
}

#[test]
fn a_dial_asking_for_an_extension_by_a_sealed_line_is_refused() {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    let name = b"sec-websocket-extensions";
    let mut line = Vec::new();
    line.extend_from_slice(&(name.len() as u32).to_le_bytes());
    line.extend_from_slice(&18u32.to_le_bytes());
    line.extend_from_slice(name);
    r.put(tag::H_SEALED_PAIR, &line).unwrap();
    let fail = request(r.as_bytes(), KEY.as_bytes()).unwrap_err();
    assert_eq!(fail.code(), refused::R_INVALID);
}

#[test]
fn an_opening_that_is_not_a_get_or_states_two_versions_or_no_upgrade_token_is_refused() {
    // Not GET.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "POST").unwrap();
    r.put_text(tag::H_PATH, "/echo").unwrap();
    r.put_text(tag::H_AUTHORITY, "svc.test").unwrap();
    for (name, value) in good() {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    assert!(matches!(
        read_upgrade(r.as_bytes()),
        Err(Refuse::Invalid(_))
    ));
    // Two version lines, even both 13.
    let mut twice = good();
    twice.push(("sec-websocket-version", "13"));
    assert_eq!(
        read_upgrade(&head(&twice, &[])).unwrap_err(),
        Refuse::Version
    );
    // A connection header that names the token only inside another word.
    let mut lines = without("connection");
    lines.push(("connection", "notupgrade"));
    assert!(matches!(
        read_upgrade(&head(&lines, &[])),
        Err(Refuse::Invalid(_))
    ));
    // The tokens are matched case-insensitively, as list members.
    let mut lines = without("upgrade");
    lines.push(("upgrade", "h2c, WebSocket"));
    assert!(read_upgrade(&head(&lines, &[])).is_ok());
}

#[test]
fn a_dialled_target_or_host_with_a_space_or_control_byte_is_refused() {
    for (path, authority) in [
        ("/x HTTP/1.1\r\nx: y", "api.test"),
        ("/x\ty", "api.test"),
        ("/x", "api.test\r\nx: y"),
        ("/x", "api test"),
    ] {
        let mut r = Reply::new();
        r.put_text(tag::H_METHOD, "GET").unwrap();
        r.put_text(tag::H_PATH, path).unwrap();
        r.put_text(tag::H_AUTHORITY, authority).unwrap();
        assert!(
            request_flat(r.as_bytes(), KEY).is_err(),
            "{path:?} {authority:?}"
        );
    }
}

#[test]
fn a_101_that_is_not_a_websocket_upgrade_or_repeats_its_accept_is_refused() {
    for lines in [
        format!("connection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\n"),
        format!("upgrade: websocket\r\nsec-websocket-accept: {ACCEPT}\r\n"),
        format!(
            "upgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-accept: {ACCEPT}\r\n"
        ),
    ] {
        let wire = format!("HTTP/1.1 101 x\r\n{lines}\r\n");
        let answer = read_response_head(wire.as_bytes(), 0).unwrap().unwrap();
        assert!(check_switch(&answer, ACCEPT.as_bytes(), &[] as &[&str]).is_err(), "{lines:?}");
    }
    let wire = format!(
        "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: a\r\nsec-websocket-protocol: b\r\n\r\n"
    );
    let answer = read_response_head(wire.as_bytes(), 0).unwrap().unwrap();
    let offered = ["a".to_owned(), "b".to_owned()];
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &offered).is_err());
}

#[test]
fn an_answer_head_of_exactly_the_limit_is_read() {
    let mut wire = b"HTTP/1.1 403 x\r\nx-pad: ".to_vec();
    wire.resize(RESPONSE_HEAD_MAX - 4, b'a');
    wire.extend_from_slice(b"\r\n\r\n");
    let answer = read_response_head(&wire, 0).unwrap().expect("whole");
    assert_eq!(answer.head_len, RESPONSE_HEAD_MAX);
}

#[test]
fn junk_after_a_chunk_or_an_overlong_chunk_line_ends_the_body_unwhole() {
    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = b"3\r\nabcjunk\r\n".iter().copied().collect();
    let mut body = Vec::new();
    assert_eq!(decoder.feed(&mut inbound, &mut body), Some(false));
    assert_eq!(body, b"abc");

    let mut decoder = Dechunk::default();
    let mut inbound: VecDeque<u8> = std::iter::repeat_n(b'1', CHUNK_LINE_MAX + 1).collect();
    assert_eq!(decoder.feed(&mut inbound, &mut Vec::new()), Some(false));
}

#[test]
fn a_dialled_targets_fragment_is_not_sent_and_sealed_query_pairs_go_before_it() {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/socket?a=1#frag").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    let mut query = Vec::new();
    query.extend_from_slice(&5u32.to_le_bytes());
    query.extend_from_slice(&12u32.to_le_bytes());
    query.extend_from_slice(b"token");
    r.put(tag::H_SEALED_QUERY, &query).unwrap();
    let (segs, _) = request(r.as_bytes(), KEY.as_bytes()).unwrap();
    assert_eq!(segs[0], Seg::Bytes(b"GET /socket?a=1&token=".to_vec()));
    assert_eq!(segs[1], Seg::Sealed { slot: 0, len: 12 });

    let (wire, _) = request_flat(&dial_head_at("#only"), KEY).unwrap();
    assert!(wire.starts_with(b"GET / HTTP/1.1\r\n"));
}

/// A dialled head with no lines, at `path`.
fn dial_head_at(path: &str) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, path).unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.as_bytes().to_vec()
}

/// A sealed record body: `name_len`, `len`, then the name.
fn sealed(name: &[u8], len: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(name.len() as u32).to_le_bytes());
    body.extend_from_slice(&len.to_le_bytes());
    body.extend_from_slice(name);
    body
}

/// GOLDEN (S6): the handshake's wire bytes, both ends, exactly as this transport writes them today; the move onto
/// the SDK's HTTP/1.1 helpers must not change one byte.
#[test]
fn the_handshake_wire_bytes_are_pinned() {
    // The 101: status line, the three owned lines, then the supplied ones in order.
    assert_eq!(
        response(ACCEPT.as_bytes(), &[]),
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {ACCEPT}\r\n\r\n"
        )
        .into_bytes()
    );
    assert_eq!(
        response(
            ACCEPT.as_bytes(),
            &[("sec-websocket-protocol", b"chat"), ("x-trace", b"a\tb")]
        ),
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: chat\r\nx-trace: a\tb\r\n\r\n"
        )
        .into_bytes()
    );
    // A dial with no authority: the head's own host line, in place.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "").unwrap();
    r.put_pair(tag::PAIR, "Host", b"h.test:8080").unwrap();
    r.put_pair(tag::PAIR, "x-a", b"1").unwrap();
    let (wire, offered) = request_flat(r.as_bytes(), KEY).expect("a request");
    assert!(offered.is_empty());
    assert_eq!(
        String::from_utf8(wire).unwrap(),
        format!(
            "GET / HTTP/1.1\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: {KEY}\r\nHost: h.test:8080\r\nx-a: 1\r\n\r\n"
        )
    );
    // A dial with sealed values: the runs around them, query slots first, then the line slots.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws?a=1#frag").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put(tag::H_SEALED_QUERY, &sealed(b"token", 7)).unwrap();
    r.put_pair(tag::PAIR, "host", b"ignored.test").unwrap();
    r.put_pair(tag::PAIR, "x-b", b"2").unwrap();
    r.put(tag::H_SEALED_PAIR, &sealed(b"authorization", 9))
        .unwrap();
    let (segs, _) = request(r.as_bytes(), KEY.as_bytes()).expect("a request");
    assert_eq!(
        segs,
        [
            Seg::Bytes(b"GET /ws?a=1&token=".to_vec()),
            Seg::Sealed { slot: 0, len: 7 },
            Seg::Bytes(
                format!(
                    " HTTP/1.1\r\nhost: api.test\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: {KEY}\r\nx-b: 2\r\nauthorization: "
                )
                .into_bytes()
            ),
            Seg::Sealed { slot: 1, len: 9 },
            Seg::Bytes(b"\r\n\r\n".to_vec()),
        ]
    );
}

/// GOLDEN (S6): the answer reader's refusal texts (they reach core as the protocol failure's words) and what it
/// reads from a whole head.
#[test]
fn the_answer_reader_texts_and_reading_are_pinned() {
    for (wire, text) in [
        (
            &b"SMTP/1.1 220 hi\r\n\r\n"[..],
            "the answer is not HTTP/1.x",
        ),
        (
            &b"HTTP/1.1 20 x\r\n\r\n"[..],
            "the status code is not three digits",
        ),
        (
            &b"HTTP/1.1 2x0 x\r\n\r\n"[..],
            "the status code is not three digits",
        ),
        (
            &b"HTTP/1.1 \xff\r\n\r\n"[..],
            "the status line is not UTF-8",
        ),
        (
            &b"HTTP/1.1 200 x\r\nno colon\r\n\r\n"[..],
            "a header line has no colon",
        ),
        (
            &b"HTTP/1.1 200 x\r\na b: c\r\n\r\n"[..],
            "a header name is not a token",
        ),
        (
            &b"HTTP/1.1 200 x\r\n\xff: c\r\n\r\n"[..],
            "a header name is not UTF-8",
        ),
        (
            &b"HTTP/1.1 200 x\r\na: b\x01c\r\n\r\n"[..],
            "a header value carries a control byte",
        ),
    ] {
        assert_eq!(read_response_head(wire, 0).unwrap_err(), text, "{wire:?}");
    }
    assert_eq!(
        read_response_head(&vec![b'a'; RESPONSE_HEAD_MAX + 1], 0).unwrap_err(),
        "the answer's head is over 64 KiB"
    );
    let answer = read_response_head(
        b"HTTP/1.0 403 Nope Nope\r\nX-One:  a \r\nx-one: b\r\nContent-Length: 0\r\n\r\nrest",
        0,
    )
    .unwrap()
    .expect("whole");
    assert_eq!(answer.status, 403);
    assert_eq!(answer.head_len, 67);
    assert_eq!(
        answer.headers,
        [
            ("x-one".to_owned(), b"a".to_vec()),
            ("x-one".to_owned(), b"b".to_vec()),
            ("content-length".to_owned(), b"0".to_vec()),
        ]
    );
}

/// S6: the HTTP/1.1 reading and line writing are the SDK's `busbar_plugin_sdk::http1`, not a copy kept here.
#[test]
fn the_http1_reader_and_writers_are_the_sdks() {
    let source = include_str!("../handshake.rs");
    assert!(
        !source.contains("fn read_answer"),
        "handshake.rs keeps its own HTTP/1.1 answer reader; use busbar_plugin_sdk::http1"
    );
}

#[test]
fn dial_request_blocks_framing_hop_by_hop_and_conflicting_host_headers() {
    use busbar_plugin_sdk::fail::refused;
    for name in [
        "content-length",
        "transfer-encoding",
        "keep-alive",
        "te",
        "trailer",
        "proxy-connection",
    ] {
        let head = dial_head(&[(name, "1")]);
        match request_flat(&head, KEY) {
            Ok((wire, _)) => {
                let text = String::from_utf8(wire).unwrap().to_ascii_lowercase();
                assert!(
                    !text.contains(&format!("\r\n{name}:")),
                    "{name} leaked onto dialled wire: {text}"
                );
            }
            Err(fail) => assert_eq!(fail.code(), refused::R_INVALID),
        }

        let mut r = Reply::new();
        r.put_text(tag::H_METHOD, "GET").unwrap();
        r.put_text(tag::H_PATH, "/ws").unwrap();
        r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
        r.put(tag::H_SEALED_PAIR, &sealed(name.as_bytes(), 4))
            .unwrap();
        let fail = request(r.as_bytes(), KEY.as_bytes()).unwrap_err();
        assert_eq!(fail.code(), refused::R_INVALID, "sealed {name}");
    }

    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put(tag::H_SEALED_PAIR, &sealed(b"Host", 8)).unwrap();
    assert_eq!(
        request(r.as_bytes(), KEY.as_bytes()).unwrap_err().code(),
        refused::R_INVALID
    );

    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_pair(tag::PAIR, "Host", b"one.test").unwrap();
    r.put_pair(tag::PAIR, "host", b"two.test").unwrap();
    assert_eq!(
        request_flat(r.as_bytes(), KEY).unwrap_err().code(),
        refused::R_INVALID
    );
}

#[test]
fn read_upgrade_rejects_missing_or_malformed_authority_method_status_and_response_lines() {
    // Missing H_METHOD.
    let mut r = Reply::new();
    r.put_text(tag::H_AUTHORITY, "svc.test").unwrap();
    for (name, value) in good() {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    assert!(matches!(
        read_upgrade(r.as_bytes()),
        Err(Refuse::Invalid(_))
    ));

    // Missing H_STATUS still checks upgrade, or missing H_AUTHORITY / empty / whitespace / control-byte authority.
    for bad_auth in [None, Some(""), Some("svc test"), Some("svc\x01test")] {
        let mut r = Reply::new();
        r.put_text(tag::H_METHOD, "GET").unwrap();
        if let Some(auth) = bad_auth {
            r.put_text(tag::H_AUTHORITY, auth).unwrap();
        }
        for (name, value) in good() {
            r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
        }
        r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
            .unwrap();
        assert!(
            matches!(read_upgrade(r.as_bytes()), Err(Refuse::Invalid(_))),
            "authority {bad_auth:?}"
        );
    }

    // Malformed response lines supplied after H_STATUS(101).
    for (name, value) in [("bad name", "1"), ("x-ok", "val\x01")] {
        assert!(
            matches!(
                read_upgrade(&head(&good(), &[(name, value)])),
                Err(Refuse::Invalid(_))
            ),
            "respond {name:?}={value:?}"
        );
    }
}

#[test]
fn request_validation_and_sealed_query_edge_cases() {
    use busbar_plugin_sdk::fail::refused;

    // SealedQuery after SealedPair is refused.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put(tag::H_SEALED_PAIR, &sealed(b"x-secret", 4)).unwrap();
    r.put(tag::H_SEALED_QUERY, &sealed(b"tok", 4)).unwrap();
    assert_eq!(
        request(r.as_bytes(), KEY.as_bytes()).unwrap_err().code(),
        refused::R_INVALID
    );

    // Invalid target bytes in SealedQuery names.
    for bad_q in [&b"a b"[..], b"a\rb", b"a\x7fb"] {
        let mut r = Reply::new();
        r.put_text(tag::H_METHOD, "GET").unwrap();
        r.put_text(tag::H_PATH, "/ws").unwrap();
        r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
        r.put(tag::H_SEALED_QUERY, &sealed(bad_q, 4)).unwrap();
        assert_eq!(
            request(r.as_bytes(), KEY.as_bytes()).unwrap_err().code(),
            refused::R_INVALID
        );
    }

    // Multiple SealedQuery entries on a path without '?' start with '?' then '&'.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put(tag::H_SEALED_QUERY, &sealed(b"k1", 3)).unwrap();
    r.put(tag::H_SEALED_QUERY, &sealed(b"k2", 5)).unwrap();
    let (segs, _) = request(r.as_bytes(), KEY.as_bytes()).unwrap();
    assert_eq!(segs[0], Seg::Bytes(b"GET /ws?k1=".to_vec()));
    assert_eq!(segs[1], Seg::Sealed { slot: 0, len: 3 });
    assert_eq!(segs[2], Seg::Bytes(b"&k2=".to_vec()));
    assert_eq!(segs[3], Seg::Sealed { slot: 1, len: 5 });

    // Sealed offers cannot be checked against a selection in the 101.
    for bad_name in [
        &b"\xff"[..],
        b"bad name",
        b"Upgrade",
        b"sec-websocket-key",
        b"Sec-WebSocket-Protocol",
    ] {
        let mut r = Reply::new();
        r.put_text(tag::H_METHOD, "GET").unwrap();
        r.put_text(tag::H_PATH, "/ws").unwrap();
        r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
        r.put(tag::H_SEALED_PAIR, &sealed(bad_name, 4)).unwrap();
        assert_eq!(
            request(r.as_bytes(), KEY.as_bytes()).unwrap_err().code(),
            refused::R_INVALID,
            "sealed {bad_name:?}"
        );
    }

    // Non-token header name in Pair is refused.
    assert!(request_flat(&dial_head(&[("bad name", "1")]), KEY).is_err());

    // Missing both Authority (or empty Authority) and any Host Pair is refused.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "").unwrap();
    assert!(request_flat(r.as_bytes(), KEY).is_err());

    // Non-UTF-8 subprotocol bytes in offered header are preserved exactly without lossy replacement.
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/ws").unwrap();
    r.put_text(tag::H_AUTHORITY, "api.test").unwrap();
    r.put_pair(tag::PAIR, "sec-websocket-protocol", b"chat-\x80")
        .unwrap();
    let (_, offered) = request(r.as_bytes(), KEY.as_bytes()).unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0], b"chat-\x80");
    let mut wire = format!(
        "HTTP/1.1 101 x\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {ACCEPT}\r\nsec-websocket-protocol: "
    )
    .into_bytes();
    wire.extend_from_slice(b"chat-\x80\r\n\r\n");
    let answer = read_response_head(&wire, 0).unwrap().unwrap();
    assert!(check_switch(&answer, ACCEPT.as_bytes(), &offered).is_ok());
}
