// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The RFC 6455 opening handshake, both ends, over plain bytes (IF §8.7, §12.27). Core's HTTP transport owns
//! the HTTP/1.1 wire of an upgrade: on ROLE_SERVER the request arrives parsed, as the `head` records of
//! `ConnInfo` (`begin` validates them and writes the 101); on ROLE_CLIENT core hands `emit(E_HEAD)` the
//! already-signed head and this transport writes the request line, exactly the four handshake lines of RFC 6455
//! section 4.1 and the head's own lines, then reads the answer's head. The HTTP/1.1 mechanics (token and value
//! checks, field lines, the status line, the answer reader, body framing and the chunked decoder) are the SDK's
//! `busbar_plugin_sdk::http1`. Nothing here needs the host: the caller passes the SHA-1 and the random key in.

use busbar_plugin_sdk::codec::base64_encode;
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::http1::{
    is_field_value, is_token, lists_token, push_field, push_status_line, ResponseHead,
};
use busbar_plugin_sdk::typed::transport::{Head, Name};

/// RFC 6455 section 1.3's fixed GUID, appended to the key before the SHA-1.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) const KEY_BYTES: usize = 16;
pub(crate) const KEY_TEXT_LEN: usize = 24;
pub(crate) const SHA1_BYTES: usize = 20;
pub(crate) const ACCEPT_TEXT_LEN: usize = 28;
pub(crate) const SWITCHING_PROTOCOLS: u16 = 101;

const UPGRADE: &str = "upgrade";
const CONNECTION: &str = "connection";
const KEY: &str = "sec-websocket-key";
const VERSION: &str = "sec-websocket-version";
const WEBSOCKET_VERSION: &str = "13";
const ACCEPT: &str = "sec-websocket-accept";
const EXTENSIONS: &str = "sec-websocket-extensions";
const SUBPROTOCOL: &str = "sec-websocket-protocol";
const HOST: &str = "host";
const CONTENT_LENGTH: &str = "content-length";
const TRANSFER_ENCODING: &str = "transfer-encoding";
const KEEP_ALIVE: &str = "keep-alive";
const TE: &str = "te";
const TRAILER: &str = "trailer";
const PROXY_CONNECTION: &str = "proxy-connection";

/// The four names a framer adds itself on a dialled head (IF §8.7 round 23); core drops them from every head it
/// sends, so a head that still carries one is not echoed.
pub(crate) const HANDSHAKE_NAMES: [&str; 4] = [UPGRADE, CONNECTION, KEY, VERSION];

/// Why an accepted upgrade is refused before the 101 (core answers it as the HTTP transport would have).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refuse {
    /// The version is not 13 or is missing (produces an `R_INVALID` refusal naming `(13 only)`; core's HTTP
    /// transport owns the pre-101 response).
    Version,
    /// Any other unacceptable opening.
    Invalid(&'static str),
}

impl From<Refuse> for Fail {
    fn from(why: Refuse) -> Self {
        match why {
            Refuse::Version => Fail::refused_because(
                refused::R_INVALID,
                "ws: the upgrade asks for a websocket version this transport does not speak (13 only)",
            ),
            Refuse::Invalid(why) => {
                Fail::refused_because(refused::R_INVALID, format!("ws: the upgrade is refused: {why}"))
            }
        }
    }
}

/// A valid accepted opening: the client's key, and the lines core supplied for the 101.
#[derive(Debug)]
pub(crate) struct Upgrade<'a> {
    pub(crate) key: &'a [u8; KEY_TEXT_LEN],
    pub(crate) respond: Vec<(&'a str, &'a [u8])>,
}

/// A byte disallowed in an HTTP request target or authority on the wire.
fn invalid_target_byte(b: u8) -> bool {
    b <= b' ' || b == 0x7f
}

/// RFC 6455 section 4.1: a key is the base64 of 16 bytes, so 24 characters ending in `==`, the last one
/// carrying only the two high bits of the final byte (`A`, `Q`, `g`, `w`).
fn is_key(key: &[u8; KEY_TEXT_LEN]) -> bool {
    let (encoded, padding) = key.split_at(KEY_TEXT_LEN - 2);
    padding == b"=="
        && encoded
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
        && b"AQgw".contains(&encoded[encoded.len() - 1])
}

/// The names the 101 carries only as the transport writes them, and the hop-by-hop ones no 101 may carry.
fn owned_by_the_101(name: &str) -> bool {
    [
        UPGRADE,
        CONNECTION,
        ACCEPT,
        CONTENT_LENGTH,
        TRANSFER_ENCODING,
        KEEP_ALIVE,
        HOST,
    ]
    .iter()
    .any(|owned| name.eq_ignore_ascii_case(owned))
}

fn is_handshake_name(name: &str) -> bool {
    HANDSHAKE_NAMES
        .iter()
        .any(|own| name.eq_ignore_ascii_case(own))
}

fn protocols(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|token| !token.is_empty())
}

fn is_framing_or_hop_by_hop(name: &str) -> bool {
    [
        CONTENT_LENGTH,
        TRANSFER_ENCODING,
        KEEP_ALIVE,
        TE,
        TRAILER,
        PROXY_CONNECTION,
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

/// Read and judge an accepted upgrade's `head` (`ConnInfo::head`, IF §8.7): H_METHOD, H_PATH, H_AUTHORITY,
/// the request's PAIR*, then H_STATUS(101) and the response lines core supplied (RESPOND PAIR*).
/// Request extension offers are declined. A committed response cannot select an extension.
pub(crate) fn read_upgrade(head: Head<'_>) -> Result<Upgrade<'_>, Refuse> {
    const BAD: Refuse = Refuse::Invalid("the head is not well-formed records");
    let mut method = None;
    let mut authority = None;
    let mut key: Option<&[u8]> = None;
    let mut keys = 0_usize;
    let mut version: Option<&[u8]> = None;
    let mut versions = 0_usize;
    let (mut upgrade, mut connection) = (false, false);
    let mut offered = Vec::new();
    let mut selected = false;
    let mut committed = false;
    let mut respond = Vec::new();
    for rec in head.fields() {
        let rec = rec.map_err(|_| BAD)?;
        match rec.name {
            Name::Method => method = Some(rec.value.text().map_err(|_| BAD)?),
            Name::Authority => authority = Some(rec.value.text().map_err(|_| BAD)?),
            Name::Status => {
                let status = rec.value.status().map_err(|_| BAD)?;
                if status != u32::from(SWITCHING_PROTOCOLS) {
                    return Err(Refuse::Invalid("the committed status is not 101"));
                }
                committed = true;
            }
            Name::Pair => {
                let (name, value) = rec.value.pair().map_err(|_| BAD)?;
                if committed {
                    if name.eq_ignore_ascii_case(EXTENSIONS) {
                        return Err(Refuse::Invalid("the 101 selects an unsupported extension"));
                    }
                    if owned_by_the_101(name) {
                        continue;
                    }
                    if !is_token(name) || !is_field_value(value) {
                        return Err(Refuse::Invalid(
                            "a response line core supplied is not well-formed",
                        ));
                    }
                    if name.eq_ignore_ascii_case(SUBPROTOCOL) {
                        let one = value.trim_ascii();
                        if selected
                            || !std::str::from_utf8(one).is_ok_and(is_token)
                            || !offered.contains(&one)
                        {
                            return Err(Refuse::Invalid(
                                "the 101 must select a single offered subprotocol",
                            ));
                        }
                        selected = true;
                    }
                    respond.push((name, value));
                } else if name.eq_ignore_ascii_case(SUBPROTOCOL) {
                    offered.extend(protocols(value));
                } else if name.eq_ignore_ascii_case(UPGRADE) {
                    upgrade = upgrade || lists_token(value, crate::UPGRADE_WORD);
                } else if name.eq_ignore_ascii_case(CONNECTION) {
                    connection = connection || lists_token(value, UPGRADE);
                } else if name.eq_ignore_ascii_case(KEY) {
                    keys += 1;
                    key = Some(value.trim_ascii());
                } else if name.eq_ignore_ascii_case(VERSION) {
                    versions += 1;
                    version = Some(value.trim_ascii());
                }
            }
            _ => {}
        }
    }
    if method != Some("GET") {
        return Err(Refuse::Invalid("the method is not GET"));
    }
    match authority {
        Some(host) if !host.is_empty() && !host.bytes().any(invalid_target_byte) => {}
        _ => return Err(Refuse::Invalid("the request names no single host")),
    }
    if !upgrade || !connection {
        return Err(Refuse::Invalid(
            "the request is not an upgrade to websocket",
        ));
    }
    if versions != 1 || version != Some(WEBSOCKET_VERSION.as_bytes()) {
        return Err(Refuse::Version);
    }
    match key.and_then(|key| key.try_into().ok()) {
        Some(key) if keys == 1 && is_key(key) => Ok(Upgrade { key, respond }),
        _ => Err(Refuse::Invalid(
            "the sec-websocket-key is missing, repeated or malformed",
        )),
    }
}

/// What the SHA-1 of an accept is taken over: the key, then the GUID.
pub(crate) fn accept_input(key: &[u8; KEY_TEXT_LEN]) -> [u8; KEY_TEXT_LEN + GUID.len()] {
    let mut input = [0; KEY_TEXT_LEN + GUID.len()];
    let (prefix, suffix) = input.split_at_mut(KEY_TEXT_LEN);
    prefix.copy_from_slice(key);
    suffix.copy_from_slice(GUID);
    input
}

/// The `sec-websocket-accept` value for a SHA-1 `digest` of [`accept_input`].
pub(crate) fn accept_value(digest: &[u8; SHA1_BYTES]) -> [u8; ACCEPT_TEXT_LEN] {
    let mut accept = [0; ACCEPT_TEXT_LEN];
    accept.copy_from_slice(base64_encode(digest).as_bytes());
    accept
}

/// The 101 an accepted opening is answered with: the three lines the transport owns, then the lines core supplied.
pub(crate) fn response(accept: &[u8], respond: &[(&str, &[u8])]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(160);
    push_status_line(&mut wire, SWITCHING_PROTOCOLS);
    push_field(&mut wire, CONNECTION, b"Upgrade");
    push_field(&mut wire, UPGRADE, crate::UPGRADE_WORD.as_bytes());
    push_field(&mut wire, ACCEPT, accept);
    for (name, value) in respond {
        push_field(&mut wire, name, value);
    }
    wire.extend_from_slice(b"\r\n");
    wire
}

/// A fresh handshake key: the base64 of 16 bytes the host drew.
pub(crate) fn key_text(random: &[u8; KEY_BYTES]) -> [u8; KEY_TEXT_LEN] {
    let mut key = [0; KEY_TEXT_LEN];
    key.copy_from_slice(base64_encode(random).as_bytes());
    key
}

/// A dialled head that asks for an extension: this transport negotiates none (README).
fn no_extensions() -> Fail {
    Fail::refused_because(
        refused::R_INVALID,
        "ws: websocket extensions are not negotiated",
    )
}

/// The dialled upgrade request: the request line, `host`, the four handshake lines, then `head`'s own lines
/// as handed (IF §8.7 round 22 and 23; `head` is E_HEAD's records: H_METHOD, H_PATH, H_AUTHORITY, H_SCHEME,
/// PAIR*, H_BUDGET_NS?, H_BODY_LEN?). A body-less GET upgrade carries neither budget nor length.
pub(crate) fn request(head: &[u8], key: &[u8]) -> Result<(Vec<Seg>, Vec<Vec<u8>>), Fail> {
    let bad = || {
        Fail::refused_because(
            refused::R_INVALID,
            "ws: the dialled head is not well-formed",
        )
    };
    let mut path = "/";
    let mut authority = None;
    let mut pairs: Vec<(&str, &[u8])> = Vec::new();
    let mut hosts = 0_usize;
    let mut offered: Vec<Vec<u8>> = Vec::new();
    // Sealed values, in slot order: query pairs first (the wire carries the target first, and slots are
    // covered in order), then header lines.
    let mut sealed_queries: Vec<(&[u8], u32)> = Vec::new();
    let mut sealed_lines: Vec<(&str, u32)> = Vec::new();
    for rec in Head::of(head).fields() {
        let rec = rec.map_err(|_| bad())?;
        match rec.name {
            Name::SealedQuery => {
                if !sealed_lines.is_empty() {
                    return Err(bad());
                }
                sealed_queries.push(rec.value.sealed().ok_or_else(bad)?);
            }
            Name::SealedPair => {
                let (name, len) = rec.value.sealed().ok_or_else(bad)?;
                let name = std::str::from_utf8(name).map_err(|_| bad())?;
                if !is_token(name)
                    || is_handshake_name(name)
                    || is_framing_or_hop_by_hop(name)
                    || name.eq_ignore_ascii_case(HOST)
                    || name.eq_ignore_ascii_case(SUBPROTOCOL)
                {
                    return Err(bad());
                }
                if name.eq_ignore_ascii_case(EXTENSIONS) {
                    return Err(no_extensions());
                }
                sealed_lines.push((name, len));
            }
            Name::Path => {
                let text = rec.value.text().map_err(|_| bad())?;
                if !text.is_empty() {
                    path = text;
                }
            }
            Name::Authority => authority = Some(rec.value.text().map_err(|_| bad())?),
            Name::Pair => {
                let (name, value) = rec.value.pair().map_err(|_| bad())?;
                if !is_token(name) || !is_field_value(value) {
                    return Err(bad());
                }
                if is_handshake_name(name) || is_framing_or_hop_by_hop(name) {
                    continue;
                }
                if name.eq_ignore_ascii_case(EXTENSIONS) {
                    return Err(no_extensions());
                }
                if name.eq_ignore_ascii_case(HOST) {
                    hosts += 1;
                }
                if name.eq_ignore_ascii_case(SUBPROTOCOL) {
                    offered.extend(protocols(value).map(<[u8]>::to_vec));
                }
                pairs.push((name, value));
            }
            _ => {}
        }
    }
    // A request target never carries a fragment (RFC 9112 section 3.2): sealed query pairs go before where it was.
    let path = match path.split_once('#') {
        Some(("", _)) => "/",
        Some((target, _)) => target,
        None => path,
    };
    if path.bytes().any(invalid_target_byte) {
        return Err(bad());
    }
    let authority = authority.filter(|host| !host.is_empty());
    // The request as runs of bytes around the places of its sealed values: this image never holds a
    // value, a filler, or anything of the value's length but the number the engine stated.
    let mut segs: Vec<Seg> = Vec::new();
    let mut slot = 0u32;
    let mut wire = Vec::with_capacity(256);
    wire.extend_from_slice(b"GET ");
    wire.extend_from_slice(path.as_bytes());
    let mut has_query = path.contains('?');
    for (name, len) in sealed_queries {
        if name.iter().copied().any(invalid_target_byte) {
            return Err(bad());
        }
        wire.push(if has_query { b'&' } else { b'?' });
        has_query = true;
        wire.extend_from_slice(name);
        wire.push(b'=');
        segs.push(Seg::Bytes(std::mem::take(&mut wire)));
        segs.push(Seg::Sealed { slot, len });
        slot += 1;
    }
    wire.extend_from_slice(b" HTTP/1.1\r\n");
    if let Some(host) = authority {
        if host.bytes().any(invalid_target_byte) {
            return Err(bad());
        }
        push_field(&mut wire, HOST, host.as_bytes());
    } else if hosts != 1 {
        return Err(bad());
    }
    push_field(&mut wire, UPGRADE, crate::UPGRADE_WORD.as_bytes());
    push_field(&mut wire, CONNECTION, b"Upgrade");
    push_field(&mut wire, VERSION, WEBSOCKET_VERSION.as_bytes());
    push_field(&mut wire, KEY, key);
    for (name, value) in pairs {
        if authority.is_some() && name.eq_ignore_ascii_case(HOST) {
            continue;
        }
        push_field(&mut wire, name, value);
    }
    for (name, len) in sealed_lines {
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        segs.push(Seg::Bytes(std::mem::take(&mut wire)));
        segs.push(Seg::Sealed { slot, len });
        slot += 1;
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    segs.push(Seg::Bytes(wire));
    Ok((segs, offered))
}

/// The dialled upgrade request of a head that seals nothing, as its bytes (tests pin the wire with it).
#[cfg(test)]
pub(crate) fn request_flat(head: &[u8], key: &str) -> Result<(Vec<u8>, Vec<String>), Fail> {
    let (segs, offered) = request(head, key.as_bytes())?;
    let mut wire = Vec::new();
    for seg in segs {
        match seg {
            Seg::Bytes(bytes) => wire.extend_from_slice(&bytes),
            Seg::Sealed { .. } => panic!("a head with a sealed value has no flat form"),
        }
    }
    let offered = offered
        .into_iter()
        .map(|token| String::from_utf8_lossy(&token).into_owned())
        .collect();
    Ok((wire, offered))
}

/// One run of the dialled upgrade request, in wire order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    /// Bytes this image writes.
    Bytes(Vec<u8>),
    /// The whole of sealed value `slot` (`len` bytes), which the engine writes.
    Sealed { slot: u32, len: u32 },
}

/// Judge a 101: an upgrade to websocket whose accept is `expected`, which names no extension (this end offered
/// none, RFC 6455 section 4.1) and selects at most one of the `offered` subprotocols.
pub(crate) fn check_switch(
    answer: &ResponseHead,
    expected: &[u8],
    offered: &[impl AsRef<[u8]>],
) -> Result<(), &'static str> {
    if !answer
        .all(UPGRADE)
        .any(|v| lists_token(v, crate::UPGRADE_WORD))
    {
        return Err("the 101 does not upgrade to websocket");
    }
    if !answer.all(CONNECTION).any(|v| lists_token(v, UPGRADE)) {
        return Err("the 101 does not carry connection: upgrade");
    }
    let mut accepts = answer.all(ACCEPT);
    match (accepts.next(), accepts.next()) {
        (Some(accept), None) if accept == expected => {}
        _ => return Err("the sec-websocket-accept does not match the key"),
    }
    if answer.all(EXTENSIONS).next().is_some() {
        return Err("the 101 names an extension nobody offered");
    }
    let mut chosen = answer.all(SUBPROTOCOL);
    match (chosen.next(), chosen.next()) {
        (None, _) => {}
        (Some(one), None) if offered.iter().any(|o| o.as_ref() == one) => {}
        _ => return Err("the 101 selects a subprotocol that was not offered"),
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/handshake_tests.rs"]
pub(crate) mod tests;
