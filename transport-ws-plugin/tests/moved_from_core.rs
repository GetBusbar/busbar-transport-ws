// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ws ASSERTIONS THAT LEFT CORE (PLUGIN-TEST-MOVES.md), run against this repo's own ws door:
//! the door frames a dialled socket against a real far end, and a real WebSocket client is served
//! by the door through the test host. The sockets are the test's own: no carrier plugin, no plane,
//! no core router and no core build take part.

use busbar_contract::abi::transport::SIDE_DIAL;
use busbar_core_connector::compose::EXCHANGE_STREAM;
use busbar_core_connector::framer::{Established, Framing};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[path = "support/host.rs"]
mod host;
use host::{open_ws, serve};

/// The door dials `ws://<far>/echo` and a real far end checks the wire.
#[test]
fn the_ws_door_drives_a_dialled_socket_against_a_real_far_end() {
    let (door, stated) = open_ws();
    assert_eq!(
        door.facts().role,
        busbar_contract::abi::transport::ROLE_FRAMER
    );
    assert!(stated.sessions.contains(&door.facts().claims[0]));
    let worker = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    worker.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("far end");
        let far = listener.local_addr().expect("address").to_string();
        let far_end = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.expect("head byte"));
                assert!(head.len() < 16_384, "bounded WebSocket upgrade head");
            }
            let head = std::str::from_utf8(&head).expect("head text");
            assert!(head.starts_with("GET "));
            let key = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim())
                })
                .expect("the ws door sends its upgrade key");
            let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .expect("answer the upgrade");
            let mut echoed = 0;
            while echoed < 40_008 {
                let first = socket.read_u8().await.expect("first");
                let second = socket.read_u8().await.expect("second");
                assert_eq!(first & 0x70, 0, "no unnegotiated extensions");
                assert_ne!(second & 0x80, 0, "client frames must be masked");
                let length = match second & 0x7f {
                    126 => u64::from(socket.read_u16().await.expect("len16")),
                    127 => socket.read_u64().await.expect("len64"),
                    length => u64::from(length),
                };
                assert!(length <= 40_008, "bounded real wire frame");
                let mut mask = [0; 4];
                socket.read_exact(&mut mask).await.expect("mask");
                let mut payload = vec![0; usize::try_from(length).expect("length")];
                socket.read_exact(&mut payload).await.expect("payload");
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
                assert!(
                    matches!(first & 0x0f, 0..=2),
                    "only data frames are expected"
                );
                socket.write_u8(first).await.expect("echo first");
                if length < 126 {
                    socket
                        .write_u8(u8::try_from(length).expect("short"))
                        .await
                        .expect("echo len");
                } else if length <= u64::from(u16::MAX) {
                    socket.write_u8(126).await.expect("echo 126");
                    socket
                        .write_u16(u16::try_from(length).expect("u16"))
                        .await
                        .expect("echo len16");
                } else {
                    socket.write_u8(127).await.expect("echo 127");
                    socket.write_u64(length).await.expect("echo len64");
                }
                socket.write_all(&payload).await.expect("echo payload");
                echoed += payload.len();
            }
        });

        let mut wire = tokio::net::TcpStream::connect(&far).await.expect("dial");
        let established = Established {
            claim: door.facts().claims.first().map(ToString::to_string),
            scheme: Established::scheme_of(false),
            ..Established::default()
        };
        let (mut framing, first) =
            Framing::begin(door, SIDE_DIAL, &format!("ws://{far}/echo"), &established)
                .expect("the door begins a dialled framing");
        wire.write_all(&first.wire).await.expect("send the upgrade");
        let payload: Vec<u8> = (0..=255_u8).cycle().take(40_000).collect();
        let mut sent_opening = false;
        let mut got: Vec<u8> = Vec::new();
        let mut buf = vec![0_u8; 64 * 1024];
        let want = 8 + payload.len();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while got.len() < want {
            assert!(std::time::Instant::now() < deadline, "the far end answers");
            let n = tokio::time::timeout(std::time::Duration::from_secs(10), wire.read(&mut buf))
                .await
                .expect("the far end answers")
                .expect("read");
            assert_ne!(n, 0, "the far end stays open");
            let answered = framing.ingest(&buf[..n], false).expect("ingest");
            if !answered.wire.is_empty() {
                wire.write_all(&answered.wire).await.expect("send");
            }
            if !sent_opening {
                sent_opening = true;
                for message in [&b"opening;"[..], &payload[..]] {
                    let sent = framing
                        .emit(EXCHANGE_STREAM, message, true, false)
                        .expect("the door takes the message");
                    wire.write_all(&sent.wire).await.expect("send the frames");
                }
            }
            for piece in &answered.pieces {
                if !piece.fields && !piece.failed && !piece.ends_stream() {
                    got.extend_from_slice(&piece.bytes);
                }
            }
        }
        assert_eq!(&got[..8], b"opening;");
        assert_eq!(&got[8..], &payload[..]);
        far_end.await.expect("the far end checked every frame");
    });
}

/// An admitted session is bridged both ways until it ends: the upgrade is answered 101, text stays
/// text, a binary message comes back as text, and the socket closes with the session.
#[test]
fn an_admitted_session_is_bridged_both_ways_until_the_session_ends() {
    let worker = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&worker, async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let (door, _) = open_ws();
        let server = tokio::task::spawn_local(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            serve(door, socket, |whole, _| {
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(whole);
                (out, true, whole == b"bye")
            })
            .await;
        });
        let (done, finished) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let stream = std::net::TcpStream::connect(addr).expect("connect");
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("timeout");
            let (mut socket, response) =
                tungstenite::client(format!("ws://{addr}/session-route-test/live"), stream)
                    .expect("the upgrade is answered");
            assert_eq!(response.status(), 101);
            for text in ["one", "two"] {
                socket
                    .send(tungstenite::Message::Text(text.into()))
                    .expect("send text");
                assert_eq!(
                    socket.read().expect("read the echo"),
                    tungstenite::Message::Text(format!("echo:{text}").into()),
                    "text stays text"
                );
            }
            socket
                .send(tungstenite::Message::Binary(b"bye".to_vec().into()))
                .expect("send binary");
            assert_eq!(
                socket.read().expect("read the echo"),
                tungstenite::Message::Text("echo:bye".into()),
                "a binary message comes back as text"
            );
            let ended = matches!(socket.read(), Err(_) | Ok(tungstenite::Message::Close(_)));
            let _ = done.send(ended);
        });
        let ended = tokio::time::timeout(std::time::Duration::from_secs(10), finished)
            .await
            .expect("the client finished")
            .expect("the client reported");
        assert!(ended, "the socket closed with the session");
        server.await.expect("the session handler finished");
    });
}
