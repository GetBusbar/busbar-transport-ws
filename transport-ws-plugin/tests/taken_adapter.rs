// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport adapter coverage for `Ws::ingest`: verifies through the real linked plugin entry
//! that the emitted `TAKEN` record carries the session's actual consumed byte count rather than
//! the full input length whenever trailing residue remains.

use busbar_plugin_sdk::ffi::host::{Instance, OpenAnswer, OutLease, Session};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::host_side::watch::{ENTRY_CANCEL, ENTRY_CLOSE, ENTRY_OPEN};
use busbar_plugin_sdk::records::{tag, Records, Reply, U32Rec, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice, Status, Str};

const MAX_OUT: usize = 1 << 20;
const NOW: u64 = 1_000_000_000;
const SLOT: u32 = 1;
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

struct StubCrypto;

struct StubStream {
    alg: u32,
}

fn out_len(alg: u32) -> usize {
    use busbar_plugin_sdk::host::alg as a;
    match alg {
        a::SHA1 | a::HMAC_SHA1 => 20,
        a::SHA384 | a::HMAC_SHA384 => 48,
        a::SHA512 | a::HMAC_SHA512 => 64,
        _ => 32,
    }
}

impl StreamDigest for StubStream {
    fn update(&mut self, _data: &[u8]) {}
    fn finish(self: Box<Self>) -> CryptoOut {
        let len = out_len(self.alg);
        CryptoOut::written(len, |out| {
            out.fill(0x5a);
            Ok(())
        })
    }
}

impl HostCrypto for StubCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        let len = out_len(r.alg);
        CryptoOut::written(len, |out| {
            out.fill(0x5a);
            Ok(())
        })
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        out.fill(0xa5);
        Ok(())
    }
    fn hmac_sha256_parts(_key: &[u8], _parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        Ok([0x5a; 32])
    }
    fn digest_stream(alg: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Ok(Box::new(StubStream { alg }))
    }
}

static TEST_HOST: Host = host::<StubCrypto>();

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("method slot fits u8")
}

fn call_entry(entry_index: u8, f: impl FnOnce(&mut OutLease) -> Status) -> (Status, Vec<u8>) {
    let mut block = vec![0_u8; MAX_OUT];
    entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("entry guard ran")
}

fn release<T>(entry_index: u8, handle: T) {
    let _ = entry::guard_fixed(SLOT, entry_index, &mut [], |_| drop(handle));
}

fn taken_records(answer: &[u8]) -> (u16, Vec<(u32, u32)>) {
    let mut recs = Records::new(answer).map(|r| r.expect("well framed"));
    let first = recs.next().expect("at least one record");
    let first_tag = first.tag;
    let mut taken = Vec::new();
    for rec in core::iter::once(first).chain(recs) {
        if rec.tag == 0x0121 {
            assert_eq!(rec.body.len(), 8, "TAKEN is a U32Rec");
            taken.push((
                u32::from_le_bytes(rec.body[..4].try_into().unwrap()),
                u32::from_le_bytes(rec.body[4..].try_into().unwrap()),
            ));
        }
    }
    (first_tag, taken)
}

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
    ] {
        r.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    r.put_pod(tag::H_STATUS, &U32Rec { value: 101, _r: 0 })
        .unwrap();
    r.as_bytes().to_vec()
}

fn dial_head() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "GET").unwrap();
    r.put_text(tag::H_PATH, "/feed").unwrap();
    r.put_text(tag::H_AUTHORITY, "up.test").unwrap();
    r.put_text(tag::H_SCHEME, "ws").unwrap();
    r.as_bytes().to_vec()
}

fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut f = vec![(u8::from(fin) << 7) | opcode, 0x80 | payload.len() as u8];
    f.extend_from_slice(&mask);
    f.extend(payload.iter().enumerate().map(|(k, b)| b ^ mask[k % 4]));
    f
}

fn conn<'a>(role: u32, flags: u32, head: &'a [u8]) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags,
        alpn: Str::new("http/1.1"),
        sni: Str::new("svc.test"),
        peer: Str::new("192.0.2.9:50000"),
        local: Str::new("192.0.2.1:443"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::new(head),
        local_fingerprint: Str::EMPTY,
        mono_ns: NOW,
    }
}

fn ingest(session: &mut Session<tp::Marker>, rx: &[u8]) -> Vec<u8> {
    let (status, answer) = call_entry(method(tp::slot::ingest), |lease| {
        tp::pack::ingest(NOW, Bytes::new(rx), |c| {
            session.call(tp::slot::ingest, c, lease)
        })
    });
    assert_eq!(status, Status::OK);
    answer
}

#[test]
fn linked_ws_ingest_emits_actual_taken_on_residue() {
    let image = Admitted::linked(&busbar_transport_ws::PLUGIN).expect("linked ws plugin");
    let mut inst: Option<Instance<tp::Marker>> = None;
    let (status, _) = call_entry(ENTRY_OPEN, |lease| {
        let answer = image.open::<tp::Marker>(&TEST_HOST, b"{}".to_vec(), 0, lease);
        match answer {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(_) => Status::FAULT,
        }
    });
    assert_eq!(status, Status::OK);
    let inst = std::sync::Arc::new(inst.expect("opened instance"));

    // 1. Accepted server session: close frame followed by a trailing frame takes only the close frame, then 0.
    let up = upgrade_head();
    let server_conn = conn(tp::ROLE_SERVER, tp::CONN_UPGRADED, &up);
    let mut session = None;
    let (status, _) = call_entry(method(tp::slot::begin), |lease| {
        let (status, opened) = tp::pack::begin(NOW, &server_conn, |c| {
            inst.open_session(tp::slot::begin, c, lease)
        });
        session = opened;
        status
    });
    assert_eq!(status, Status::OK);
    let mut server = session.expect("accepted server session");

    let close = frame(true, 8, &1000u16.to_be_bytes());
    let mut with_residue = close.clone();
    with_residue.extend(frame(true, 1, b"after"));
    let answer = ingest(&mut server, &with_residue);
    assert_eq!(
        taken_records(&answer),
        (0x0121, vec![(close.len() as u32, 0)])
    );
    assert!(close.len() < with_residue.len());

    let later = frame(true, 1, b"later");
    let answer = ingest(&mut server, &later);
    assert_eq!(taken_records(&answer), (0x0121, vec![(0, 0)]));
    release(ENTRY_CANCEL, server);

    // 2. Idle dialled client before emit(E_HEAD) reports TAKEN 0.
    let client_conn = conn(tp::ROLE_CLIENT, 0, b"");
    let mut session = None;
    let (status, _) = call_entry(method(tp::slot::begin), |lease| {
        let (status, opened) = tp::pack::begin(NOW, &client_conn, |c| {
            inst.open_session(tp::slot::begin, c, lease)
        });
        session = opened;
        status
    });
    assert_eq!(status, Status::OK);
    let mut client = session.expect("dialled client session");

    let answer = ingest(&mut client, b"early bytes");
    assert_eq!(taken_records(&answer), (0x0121, vec![(0, 0)]));

    // 3. Dialled client receiving a completed 403 answer followed by residue takes only the 403 answer.
    let head = dial_head();
    let (status, _) = call_entry(method(tp::slot::emit), |lease| {
        let blobs = [Bytes::new(&head)];
        tp::pack::emit(NOW, 0, tp::E_HEAD, 0, 0, Slice::new(&blobs), |c| {
            client.call(tp::slot::emit, c, lease)
        })
    });
    assert_eq!(status, Status::OK);

    let refused = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 4\r\n\r\nnope";
    let mut rx = refused.to_vec();
    rx.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
    let answer = ingest(&mut client, &rx);
    assert_eq!(
        taken_records(&answer),
        (0x0121, vec![(refused.len() as u32, 0)])
    );
    assert!(refused.len() < rx.len());

    release(ENTRY_CANCEL, client);
    release(ENTRY_CLOSE, inst);
}
