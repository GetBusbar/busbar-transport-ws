// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ws ASSERTIONS THAT LEFT CORE (PLUGIN-TEST-MOVES.md), run against this repo's own ws door on
//! the plugin test facade: the door frames a dialled socket against a real far end, and a real
//! WebSocket client is served by the door through the test host. The sockets are the test's own: no
//! carrier plugin, no plane, no core router and no core build take part.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use busbar_contract::abi::transport::SIDE_DIAL;
use busbar_transport_ws_plugin::linked;

#[path = "support/host.rs"]
mod host;
use host::{serve, Session, EXCHANGE_STREAM};

fn read_u8(socket: &mut TcpStream) -> u8 {
    let mut b = [0_u8; 1];
    socket.read_exact(&mut b).expect("one byte");
    b[0]
}

/// The far end of a dialled upgrade: it answers the upgrade, then checks and echoes every frame.
fn far_end(listener: TcpListener) {
    let (mut socket, _) = listener.accept().expect("accept");
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(read_u8(&mut socket));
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
        .expect("answer the upgrade");
    let mut echoed = 0;
    while echoed < 40_008 {
        let first = read_u8(&mut socket);
        let second = read_u8(&mut socket);
        assert_eq!(first & 0x70, 0, "no unnegotiated extensions");
        assert_ne!(second & 0x80, 0, "client frames must be masked");
        let length = match second & 0x7f {
            126 => {
                let mut b = [0_u8; 2];
                socket.read_exact(&mut b).expect("len16");
                u64::from(u16::from_be_bytes(b))
            }
            127 => {
                let mut b = [0_u8; 8];
                socket.read_exact(&mut b).expect("len64");
                u64::from_be_bytes(b)
            }
            length => u64::from(length),
        };
        assert!(length <= 40_008, "bounded real wire frame");
        let mut mask = [0; 4];
        socket.read_exact(&mut mask).expect("mask");
        let mut payload = vec![0; usize::try_from(length).expect("length")];
        socket.read_exact(&mut payload).expect("payload");
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
        assert!(
            matches!(first & 0x0f, 0..=2),
            "only data frames are expected"
        );
        let mut frame = vec![first];
        if length < 126 {
            frame.push(u8::try_from(length).expect("short"));
        } else if length <= u64::from(u16::MAX) {
            frame.push(126);
            frame.extend_from_slice(&u16::try_from(length).expect("u16").to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&length.to_be_bytes());
        }
        frame.extend_from_slice(&payload);
        socket.write_all(&frame).expect("echo the frame");
        echoed += payload.len();
    }
}

/// The door dials `ws://<far>/echo` and a real far end checks the wire.
#[test]
fn the_ws_door_drives_a_dialled_socket_against_a_real_far_end() {
    assert!(
        linked::SESSION,
        "the ws door states that its wire carries sessions"
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("far end");
    let far = listener.local_addr().expect("address").to_string();
    let far_end = std::thread::spawn(move || far_end(listener));

    let mut wire = TcpStream::connect(&far).expect("dial");
    wire.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let (mut session, first) = Session::begin(SIDE_DIAL, &format!("ws://{far}/echo"))
        .expect("the door begins a dialled framing");
    wire.write_all(&first.wire).expect("send the upgrade");
    let payload: Vec<u8> = (0..=255_u8).cycle().take(40_000).collect();
    let mut sent_opening = false;
    let mut got: Vec<u8> = Vec::new();
    let mut buf = vec![0_u8; 64 * 1024];
    let want = 8 + payload.len();
    let deadline = Instant::now() + Duration::from_secs(10);
    while got.len() < want {
        assert!(Instant::now() < deadline, "the far end answers");
        let n = wire.read(&mut buf).expect("the far end answers");
        assert_ne!(n, 0, "the far end stays open");
        let answered = session.ingest(&buf[..n], false).expect("ingest");
        if !answered.wire.is_empty() {
            wire.write_all(&answered.wire).expect("send");
        }
        if !sent_opening {
            sent_opening = true;
            for message in [&b"opening;"[..], &payload[..]] {
                let sent = session
                    .emit(EXCHANGE_STREAM, message, false)
                    .expect("the door takes the message");
                wire.write_all(&sent.wire).expect("send the frames");
            }
        }
        for piece in &answered.pieces {
            if piece.is_payload() {
                got.extend_from_slice(&piece.bytes);
            }
        }
    }
    assert_eq!(&got[..8], b"opening;");
    assert_eq!(&got[8..], &payload[..]);
    far_end.join().expect("the far end checked every frame");
}

/// An admitted session is bridged both ways until it ends: the upgrade is answered 101, text stays
/// text, a binary message comes back as text, and the socket closes with the session.
#[test]
fn an_admitted_session_is_bridged_both_ways_until_the_session_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("address");
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().expect("accept");
        serve(socket, |whole, _| {
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(whole);
            (out, true, whole == b"bye")
        });
    });
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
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
    let ended = finished
        .recv_timeout(Duration::from_secs(10))
        .expect("the client finished");
    assert!(ended, "the socket closed with the session");
    server.join().expect("the session handler finished");
}
