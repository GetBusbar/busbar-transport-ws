// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 6455 opening handshake framing for adopted server upgrades and dialled client requests.
//! Pure over byte slices: callers supply host SHA-1 digests and random key bytes.

use busbar_plugin_sdk::codec::base64_encode;
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::http1::{
    is_field_value, is_token, lists_token, push_field, push_status_line, ResponseHead,
};
use busbar_plugin_sdk::typed::transport::{Head, Name};

/// RFC 6455 section 1.3 WebSocket GUID.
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

/// Headers written by the transport on dialled upgrades and never echoed from caller heads.
pub(crate) const HANDSHAKE_NAMES: [&str; 4] = [UPGRADE, CONNECTION, KEY, VERSION];

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refuse {
    Version,
    Invalid(&'static str),
}

impl From<Refuse> for Fail {
    fn from(why: Refuse) -> Self {
        match why {
            Refuse::Version => Fail::refused_because(
                refused::R_INVALID,
                "ws: the upgrade asks for a websocket version this transport does not speak (13 only)",
            ),
            Refuse::Invalid(why) => Fail::refused_because(
                refused::R_INVALID,
                crate::cold::words(format_args!("ws: the upgrade is refused: {why}")),
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Upgrade<'a> {
    pub(crate) key: &'a [u8; KEY_TEXT_LEN],
    pub(crate) respond: Vec<(&'a str, &'a [u8])>,
}

fn invalid_target_byte(b: u8) -> bool {
    b <= b' ' || b == 0x7f
}

/// RFC 6455 section 4.1: 16-byte base64 key (24 chars ending in `==`, last encoded char in `AQgw`).
fn is_key(key: &[u8; KEY_TEXT_LEN]) -> bool {
    let (encoded, padding) = key.split_at(KEY_TEXT_LEN - 2);
    padding == b"=="
        && encoded
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
        && b"AQgw".contains(&encoded[encoded.len() - 1])
}

fn owned_by_the_101(name: &str) -> bool {
    match name.len() {
        4 => name.eq_ignore_ascii_case(HOST),
        7 => name.eq_ignore_ascii_case(UPGRADE),
        10 => name.eq_ignore_ascii_case(CONNECTION) || name.eq_ignore_ascii_case(KEEP_ALIVE),
        14 => name.eq_ignore_ascii_case(CONTENT_LENGTH),
        17 => name.eq_ignore_ascii_case(TRANSFER_ENCODING),
        20 => name.eq_ignore_ascii_case(ACCEPT),
        _ => false,
    }
}

fn is_handshake_name(name: &str) -> bool {
    match name.len() {
        7 => name.eq_ignore_ascii_case(UPGRADE),
        10 => name.eq_ignore_ascii_case(CONNECTION),
        17 => name.eq_ignore_ascii_case(KEY),
        21 => name.eq_ignore_ascii_case(VERSION),
        _ => false,
    }
}

fn protocols(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value
        .split(|&b| b == b',')
        .map(<[u8]>::trim_ascii)
        .filter(|token| !token.is_empty())
}

fn is_framing_or_hop_by_hop(name: &str) -> bool {
    match name.len() {
        2 => name.eq_ignore_ascii_case(TE),
        7 => name.eq_ignore_ascii_case(TRAILER),
        10 => name.eq_ignore_ascii_case(KEEP_ALIVE),
        14 => name.eq_ignore_ascii_case(CONTENT_LENGTH),
        16 => name.eq_ignore_ascii_case(PROXY_CONNECTION),
        17 => name.eq_ignore_ascii_case(TRANSFER_ENCODING),
        _ => false,
    }
}

/// Validate an adopted server upgrade head; request extensions are declined and 101 extensions refused.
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

pub(crate) fn accept_input(key: &[u8; KEY_TEXT_LEN]) -> [u8; KEY_TEXT_LEN + GUID.len()] {
    let mut input = [0; KEY_TEXT_LEN + GUID.len()];
    let (prefix, suffix) = input.split_at_mut(KEY_TEXT_LEN);
    prefix.copy_from_slice(key);
    suffix.copy_from_slice(GUID);
    input
}

pub(crate) fn accept_value(digest: &[u8; SHA1_BYTES]) -> [u8; ACCEPT_TEXT_LEN] {
    let mut accept = [0; ACCEPT_TEXT_LEN];
    accept.copy_from_slice(base64_encode(digest).as_bytes());
    accept
}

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

pub(crate) fn key_text(random: &[u8; KEY_BYTES]) -> [u8; KEY_TEXT_LEN] {
    let mut key = [0; KEY_TEXT_LEN];
    key.copy_from_slice(base64_encode(random).as_bytes());
    key
}

fn no_extensions() -> Fail {
    Fail::refused_because(
        refused::R_INVALID,
        "ws: websocket extensions are not negotiated",
    )
}

/// Build the dialled HTTP/1.1 upgrade request as wire segments around sealed credential slots.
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
    // Emit sealed query slots before sealed header slots to match wire order.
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
                    let mut line_has_token = false;
                    for token in protocols(value) {
                        if !std::str::from_utf8(token).is_ok_and(is_token)
                            || offered.iter().any(|existing| existing.as_slice() == token)
                        {
                            return Err(bad());
                        }
                        let mut owned = Vec::with_capacity(token.len());
                        owned.extend_from_slice(token);
                        offered.push(owned);
                        line_has_token = true;
                    }
                    if !line_has_token {
                        return Err(bad());
                    }
                }
                pairs.push((name, value));
            }
            _ => {}
        }
    }
    // Strip fragment per RFC 9112 section 3.2 before appending sealed query pairs.
    let path = match path.split_once('#') {
        Some(("", _)) => "/",
        Some((target, _)) => target,
        None => path,
    };
    if path.bytes().any(invalid_target_byte) {
        return Err(bad());
    }
    let authority = authority.filter(|host| !host.is_empty());
    // Pre-size wire buffers so plain credential headers never trigger an unwiped reallocation.
    let total_cap = 160usize
        .saturating_add(path.len())
        .saturating_add(authority.map_or(0, |h| h.len() + 8))
        .saturating_add(
            sealed_queries
                .iter()
                .map(|(n, _)| n.len() + 2)
                .sum::<usize>(),
        )
        .saturating_add(
            pairs
                .iter()
                .map(|(n, v)| n.len() + v.len() + 4)
                .sum::<usize>(),
        )
        .saturating_add(sealed_lines.iter().map(|(n, _)| n.len() + 4).sum::<usize>());
    let mut segs: Vec<Seg> = Vec::new();
    let mut slot = 0u32;
    let mut wire = Vec::with_capacity(total_cap);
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
        segs.push(Seg::Bytes(std::mem::replace(
            &mut wire,
            Vec::with_capacity(total_cap),
        )));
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
        if name.eq_ignore_ascii_case(HOST) {
            if authority.is_some() {
                continue;
            }
            let host = value.trim_ascii();
            if host.is_empty() || host.iter().copied().any(invalid_target_byte) {
                return Err(bad());
            }
        }
        push_field(&mut wire, name, value);
    }
    for (name, len) in sealed_lines {
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        segs.push(Seg::Bytes(std::mem::replace(
            &mut wire,
            Vec::with_capacity(total_cap),
        )));
        segs.push(Seg::Sealed { slot, len });
        slot += 1;
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    segs.push(Seg::Bytes(wire));
    Ok((segs, offered))
}

#[cfg(test)]
pub(crate) fn request_flat(head: &[u8], key: &str) -> Result<(Vec<u8>, Vec<String>), Fail> {
    let (segs, offered) = request(head, key.as_bytes())?;
    let mut wire = Vec::new();
    for seg in segs {
        match seg {
            Seg::Bytes(ref bytes) => wire.extend_from_slice(bytes),
            Seg::Sealed { .. } => panic!("a head with a sealed value has no flat form"),
        }
    }
    let offered = offered
        .into_iter()
        .map(|token| String::from_utf8_lossy(&token).into_owned())
        .collect();
    Ok((wire, offered))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    Bytes(Vec<u8>),
    Sealed { slot: u32, len: u32 },
}

impl Drop for Seg {
    /// Wipe outbound handshake bytes on drop because dialled heads can carry credentials.
    fn drop(&mut self) {
        if let Seg::Bytes(bytes) = self {
            bytes.fill(0);
            std::hint::black_box(bytes.as_mut_slice());
            bytes.clear();
        }
    }
}

/// Validate a 101 response per RFC 6455 section 4.1 (accept digest, no extensions, offered subprotocol).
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
        (Some(one), None)
            if std::str::from_utf8(one).is_ok_and(is_token)
                && offered.iter().any(|o| o.as_ref() == one) => {}
        _ => return Err("the 101 selects a subprotocol that was not offered"),
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/handshake_tests.rs"]
pub(crate) mod tests;
