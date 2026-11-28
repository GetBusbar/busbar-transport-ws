// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The RFC 6455 opening handshake, both ends, over plain bytes (IF §8.7, §12.27). Core's HTTP transport owns
//! the HTTP/1.1 wire of an upgrade: on ROLE_SERVER the request arrives parsed, as the `head` records of
//! `ConnInfo` (`begin` validates them and writes the 101); on ROLE_CLIENT core hands `emit(E_HEAD)` the
//! already-signed head and this transport writes the request line, exactly the four handshake lines of RFC 6455
//! section 4.1 and the head's own lines, then reads the answer's head itself. Nothing here needs the host: the
//! caller passes the SHA-1 and the random key in.

use std::collections::VecDeque;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::records::{tag, Records, U32Rec};

/// RFC 6455 section 1.3's fixed GUID, appended to the key before the SHA-1.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub(crate) const KEY_BYTES: usize = 16;
pub(crate) const KEY_TEXT_LEN: usize = 24;
pub(crate) const SHA1_BYTES: usize = 20;
pub(crate) const ACCEPT_TEXT_LEN: usize = 28;
pub(crate) const SWITCHING_PROTOCOLS: u16 = 101;
pub(crate) const HEAD_END: &[u8] = b"\r\n\r\n";

/// The most bytes an answer's head may take before it is judged malformed.
pub(crate) const HEAD_MAX: usize = 64 * 1024;

const UPGRADE: &str = "upgrade";
const CONNECTION: &str = "connection";
const KEY: &str = "sec-websocket-key";
const VERSION: &str = "sec-websocket-version";
const ACCEPT: &str = "sec-websocket-accept";
const EXTENSIONS: &str = "sec-websocket-extensions";
const SUBPROTOCOL: &str = "sec-websocket-protocol";
const HOST: &str = "host";
const CONTENT_LENGTH: &str = "content-length";
const TRANSFER_ENCODING: &str = "transfer-encoding";

/// The four names a framer adds itself on a dialled head (IF §8.7 round 23); core drops them from every head it
/// sends, so a head that still carries one is not echoed.
pub(crate) const HANDSHAKE_NAMES: [&str; 4] = [UPGRADE, CONNECTION, KEY, VERSION];

/// Why an accepted upgrade is refused before the 101 (core answers it as the HTTP transport would have).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refuse {
    /// The version is not 13 or is missing (RFC 6455 section 4.4: the answer lists the versions spoken).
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

/// A name that is an HTTP token (RFC 9110 section 5.6.2).
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// A field value with no line break, NUL or other control byte (HTAB excepted).
fn is_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// A byte disallowed in an HTTP request target or authority on the wire.
fn invalid_target_byte(b: u8) -> bool {
    b <= b' ' || b == 0x7f
}

/// Whether the comma-separated `value` lists `token`, compared ASCII case-insensitively.
fn lists(value: &[u8], token: &str) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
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
        "keep-alive",
        HOST,
    ]
    .iter()
    .any(|owned| name.eq_ignore_ascii_case(owned))
}

/// Read and judge an accepted upgrade's `head` (`ConnInfo::head`, IF §8.7): H_METHOD, H_PATH, H_AUTHORITY,
/// the request's PAIR*, then H_STATUS(101) and the response lines core supplied (RESPOND PAIR*).
pub(crate) fn read_upgrade(head: &[u8]) -> Result<Upgrade<'_>, Refuse> {
    const BAD: Refuse = Refuse::Invalid("the head is not well-formed records");
    let mut method = None;
    let mut authority = None;
    let mut key: Option<&[u8]> = None;
    let mut keys = 0_usize;
    let mut version: Option<&[u8]> = None;
    let mut versions = 0_usize;
    let (mut upgrade, mut connection) = (false, false);
    let mut committed = false;
    let mut respond = Vec::new();
    for rec in Records::new(head) {
        let rec = rec.map_err(|_| BAD)?;
        match rec.tag {
            tag::H_METHOD => method = Some(rec.text().map_err(|_| BAD)?),
            tag::H_AUTHORITY => authority = Some(rec.text().map_err(|_| BAD)?),
            tag::H_STATUS => {
                let status = rec.pod::<U32Rec>().map_err(|_| BAD)?;
                if status.value != u32::from(SWITCHING_PROTOCOLS) {
                    return Err(Refuse::Invalid("the committed status is not 101"));
                }
                committed = true;
            }
            tag::PAIR => {
                let (name, value) = rec.pair().map_err(|_| BAD)?;
                if committed {
                    if owned_by_the_101(name) {
                        continue;
                    }
                    if !is_token(name) || !is_value(value) {
                        return Err(Refuse::Invalid(
                            "a response line core supplied is not well-formed",
                        ));
                    }
                    respond.push((name, value));
                } else if name.eq_ignore_ascii_case(UPGRADE) {
                    upgrade = upgrade || lists(value, crate::UPGRADE_WORD);
                } else if name.eq_ignore_ascii_case(CONNECTION) {
                    connection = connection || lists(value, UPGRADE);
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
        Some(host) if !host.is_empty() && !host.bytes().any(|b| b.is_ascii_whitespace()) => {}
        _ => return Err(Refuse::Invalid("the request names no single host")),
    }
    if !upgrade || !connection {
        return Err(Refuse::Invalid(
            "the request is not an upgrade to websocket",
        ));
    }
    if versions != 1 || version != Some(&b"13"[..]) {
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
    STANDARD
        .encode_slice(digest, &mut accept)
        .expect("the encoded SHA-1 digest fits in 28 bytes");
    accept
}

/// The 101 an accepted opening is answered with: the three lines the transport owns, then the lines core supplied.
pub(crate) fn response(accept: &[u8], respond: &[(&str, &[u8])]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(160);
    wire.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\n",
    );
    wire.extend_from_slice(b"sec-websocket-accept: ");
    wire.extend_from_slice(accept);
    wire.extend_from_slice(b"\r\n");
    for (name, value) in respond {
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"\r\n");
    wire
}

/// A fresh handshake key: the base64 of 16 bytes the host drew.
#[cfg(not(feature = "test-seeded"))]
pub(crate) fn key_text(random: &[u8; KEY_BYTES]) -> [u8; KEY_TEXT_LEN] {
    let mut key = [0; KEY_TEXT_LEN];
    STANDARD
        .encode_slice(random, &mut key)
        .expect("the encoded handshake key fits in 24 bytes");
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
pub(crate) fn request(head: &[u8], key: &[u8]) -> Result<(Vec<Seg>, Vec<String>), Fail> {
    let bad = || {
        Fail::refused_because(
            refused::R_INVALID,
            "ws: the dialled head is not well-formed",
        )
    };
    let mut path = "/";
    let mut authority = None;
    let mut pairs: Vec<(&str, &[u8])> = Vec::new();
    let mut offered: Vec<String> = Vec::new();
    // Sealed values, in slot order: query pairs first (the wire carries the target first, and slots are
    // covered in order), then header lines.
    let mut sealed_queries: Vec<(&[u8], u32)> = Vec::new();
    let mut sealed_lines: Vec<(&str, u32)> = Vec::new();
    for rec in Records::new(head) {
        let rec = rec.map_err(|_| bad())?;
        match rec.tag {
            tag::H_SEALED_QUERY => {
                if !sealed_lines.is_empty() {
                    return Err(bad());
                }
                sealed_queries.push(sealed_record(rec.body).ok_or_else(bad)?);
            }
            tag::H_SEALED_PAIR => {
                let (name, len) = sealed_record(rec.body).ok_or_else(bad)?;
                let name = std::str::from_utf8(name).map_err(|_| bad())?;
                if !is_token(name)
                    || HANDSHAKE_NAMES
                        .iter()
                        .any(|own| name.eq_ignore_ascii_case(own))
                {
                    return Err(bad());
                }
                if name.eq_ignore_ascii_case(EXTENSIONS) {
                    return Err(no_extensions());
                }
                sealed_lines.push((name, len));
            }
            tag::H_PATH => {
                let text = rec.text().map_err(|_| bad())?;
                if !text.is_empty() {
                    path = text;
                }
            }
            tag::H_AUTHORITY => authority = Some(rec.text().map_err(|_| bad())?),
            tag::PAIR => {
                let (name, value) = rec.pair().map_err(|_| bad())?;
                if !is_token(name) || !is_value(value) {
                    return Err(bad());
                }
                if HANDSHAKE_NAMES
                    .iter()
                    .any(|own| name.eq_ignore_ascii_case(own))
                {
                    continue;
                }
                if name.eq_ignore_ascii_case(EXTENSIONS) {
                    return Err(no_extensions());
                }
                if name.eq_ignore_ascii_case(SUBPROTOCOL) {
                    for token in value.split(|&b| b == b',') {
                        let token = token.trim_ascii();
                        if !token.is_empty() {
                            offered.push(String::from_utf8_lossy(token).into_owned());
                        }
                    }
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
        wire.extend_from_slice(b"host: ");
        wire.extend_from_slice(host.as_bytes());
        wire.extend_from_slice(b"\r\n");
    } else if !pairs
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(HOST))
    {
        return Err(bad());
    }
    wire.extend_from_slice(
        b"upgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-version: 13\r\n",
    );
    wire.extend_from_slice(b"sec-websocket-key: ");
    wire.extend_from_slice(key);
    wire.extend_from_slice(b"\r\n");
    for (name, value) in pairs {
        if authority.is_some() && name.eq_ignore_ascii_case(HOST) {
            continue;
        }
        wire.extend_from_slice(name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value);
        wire.extend_from_slice(b"\r\n");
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

/// A sealed record's name and its value's length (H_SEALED_PAIR, H_SEALED_QUERY: engine-written, a dial's head
/// only; the head vocabulary's `SealedPairRec { name_len, len }` then the name).
fn sealed_record(body: &[u8]) -> Option<(&[u8], u32)> {
    let fixed = body.get(..8)?;
    let name_len = u32::from_le_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
    let len = u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
    let name = body.get(8..)?;
    (u32::try_from(name.len()).ok()? == name_len && !name.is_empty() && len != 0)
        .then_some((name, len))
}

/// An answer's head: its status, its lines (names lowercased), and how many bytes the head took, blank line
/// included.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, Vec<u8>)>,
    pub(crate) head_len: usize,
}

impl Answer {
    /// The values of the lines named `name` (lowercase).
    pub(crate) fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, value)| value.as_slice())
    }
}

/// Parse the answer's head out of `seen` (every byte read since the request): `Ok(None)` while it is not whole,
/// `Err` when it can never be one. Bytes before `search_from` cannot start the head terminator.
pub(crate) fn read_answer(seen: &[u8], search_from: usize) -> Result<Option<Answer>, &'static str> {
    let Some(end) = seen[search_from..]
        .windows(HEAD_END.len())
        .position(|w| w == HEAD_END)
    else {
        return if seen.len() > HEAD_MAX {
            Err("the answer's head is over 64 KiB")
        } else {
            Ok(None)
        };
    };
    let end = search_from + end;
    let head_len = end + HEAD_END.len();
    if head_len > HEAD_MAX {
        return Err("the answer's head is over 64 KiB");
    }
    let head = &seen[..end];
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let status_line = lines.next().ok_or("the answer has no status line")?;
    let text = std::str::from_utf8(status_line).map_err(|_| "the status line is not UTF-8")?;
    let mut parts = text.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err("the answer is not HTTP/1.x");
    }
    let code = parts.next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err("the status code is not three digits");
    }
    let status: u16 = code
        .parse()
        .map_err(|_| "the status code is not a number")?;
    let mut headers = Vec::new();
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err("a header line has no colon");
        };
        let name = std::str::from_utf8(&line[..colon]).map_err(|_| "a header name is not UTF-8")?;
        if !is_token(name) {
            return Err("a header name is not a token");
        }
        let value = line[colon + 1..].trim_ascii();
        if !is_value(value) {
            return Err("a header value carries a control byte");
        }
        headers.push((name.to_ascii_lowercase(), value.to_vec()));
    }
    Ok(Some(Answer {
        status,
        headers,
        head_len,
    }))
}

/// Judge a 101: an upgrade to websocket whose accept is `expected`, which names no extension (this end offered
/// none, RFC 6455 section 4.1) and selects at most one of the `offered` subprotocols.
pub(crate) fn check_switch(
    answer: &Answer,
    expected: &[u8],
    offered: &[String],
) -> Result<(), &'static str> {
    if !answer.all(UPGRADE).any(|v| lists(v, crate::UPGRADE_WORD)) {
        return Err("the 101 does not upgrade to websocket");
    }
    if !answer.all(CONNECTION).any(|v| lists(v, UPGRADE)) {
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
        (Some(one), None) if offered.iter().any(|o| o.as_bytes() == one) => {}
        _ => return Err("the 101 selects a subprotocol that was not offered"),
    }
    Ok(())
}

/// `s` as a number in `radix` when it is all digits of it and at least one (RFC 9110's `1*DIGIT`, RFC 9112's
/// `1*HEXDIG`): no sign, no space.
fn digits(s: &str, radix: u32) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| char::from(b).is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(s, radix).ok()
}

/// The `Content-Length` an answer declares: `Ok(None)` when it states none, `Err` when what it states is not a
/// length or its values disagree (RFC 9112 section 6.3), which leaves the body's end unknowable.
pub(crate) fn content_length(answer: &Answer) -> Result<Option<u64>, ()> {
    let mut declared = None;
    for value in answer.all(CONTENT_LENGTH) {
        let text = std::str::from_utf8(value).map_err(|_| ())?;
        for member in text.split(',') {
            let n = digits(member.trim(), 10).ok_or(())?;
            if *declared.get_or_insert(n) != n {
                return Err(());
            }
        }
    }
    Ok(declared)
}

/// Whether the answer's body is a single chunked coding (RFC 9112 section 6.1); `Err` for any other
/// transfer coding, which this transport cannot decode and so cannot hand up.
pub(crate) fn chunked(answer: &Answer) -> Result<bool, ()> {
    let mut chunked = false;
    for value in answer.all(TRANSFER_ENCODING) {
        let text = std::str::from_utf8(value).map_err(|_| ())?;
        for coding in text.split(',') {
            if chunked || !coding.trim().eq_ignore_ascii_case("chunked") {
                return Err(());
            }
            chunked = true;
        }
    }
    Ok(chunked)
}

/// The longest chunk-size or trailer line a refused upgrade's chunked body may carry.
const CHUNK_LINE_MAX: usize = 4096;

/// Where a chunked body's decoder stands (RFC 9112 section 7.1).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Reading a chunk-size line (extensions ignored).
    #[default]
    Size,
    /// This many data bytes of the current chunk are still to come.
    Data(u64),
    /// The line end after a chunk's data.
    DataEnd,
    /// The trailer section, after the last chunk: it ends at an empty line.
    Trailer,
    /// The body ended at its last chunk and trailers.
    Done,
    /// The coding was malformed: the body is not whole.
    Malformed,
}

/// A refused upgrade's chunked body, decoded as it arrives: the data without its chunk markers, ended at the
/// last chunk and its trailers (dropped: the head was handed up already).
#[derive(Debug, Default)]
pub(crate) struct Dechunk {
    stage: Stage,
    line: Vec<u8>,
}

impl Dechunk {
    /// Decode what `inbound` holds into `body`; `Some(whole)` once nothing more is read: `true` at the last chunk
    /// and trailers, `false` at a malformed coding.
    pub(crate) fn feed(&mut self, inbound: &mut VecDeque<u8>, body: &mut Vec<u8>) -> Option<bool> {
        loop {
            match self.stage {
                Stage::Done => return Some(true),
                Stage::Malformed => return Some(false),
                Stage::Data(n) => {
                    if inbound.is_empty() {
                        return None;
                    }
                    let take = usize::try_from(n).map_or(inbound.len(), |n| n.min(inbound.len()));
                    body.extend(inbound.drain(..take));
                    let rest = n - take as u64;
                    self.stage = if rest == 0 {
                        Stage::DataEnd
                    } else {
                        Stage::Data(rest)
                    };
                    continue;
                }
                Stage::Size | Stage::DataEnd | Stage::Trailer => {}
            }
            let b = inbound.pop_front()?;
            if b != b'\n' {
                if self.line.len() >= CHUNK_LINE_MAX {
                    self.stage = Stage::Malformed;
                    return Some(false);
                }
                self.line.push(b);
                continue;
            }
            let line = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
            self.stage = match self.stage {
                Stage::Size => {
                    let size = line.split(|c| *c == b';').next().unwrap_or_default();
                    match std::str::from_utf8(size)
                        .ok()
                        .and_then(|t| digits(t.trim(), 16))
                    {
                        Some(0) => Stage::Trailer,
                        Some(n) => Stage::Data(n),
                        None => Stage::Malformed,
                    }
                }
                Stage::DataEnd if line.is_empty() => Stage::Size,
                Stage::Trailer if line.is_empty() => Stage::Done,
                Stage::Trailer => Stage::Trailer,
                _ => Stage::Malformed,
            };
            self.line.clear();
        }
    }
}

#[cfg(test)]
#[path = "tests/handshake_tests.rs"]
pub(crate) mod tests;
