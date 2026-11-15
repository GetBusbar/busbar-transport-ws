// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TEST-ONLY HOST for this repo's `ws` door: a socket accepted by the test's own code is framed
//! by the door through the connector library's `Framing`, and the messages it yields are answered.
//! There is no carrier plugin, no plane and no core binary: the socket is the test's, the framer is
//! the door under test. Never shipped.

use std::sync::Arc;

use busbar_contract::abi::transport::SIDE_ACCEPT;
use busbar_core_connector::doors;
use busbar_core_connector::framer::{instant_of, Established, FramerDoor, Framing};
use busbar_plugin_loader::dispatch::kinds::transport::{Transport, TransportFacts};
use busbar_plugin_loader::dispatch::{load_linked, LinkedRow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The `ws` door, admitted through the loader and opened, with what it states about itself.
///
/// # Panics
/// When the door is refused or will not open.
#[must_use]
pub fn open_ws() -> (Arc<dyn FramerDoor>, TransportFacts) {
    let row = LinkedRow::of_kind::<Transport>(busbar_transport_ws::MACRO_DOOR)
        .unwrap_or_else(|e| panic!("the ws door is not a transport: {e}"));
    let plugin = load_linked::<Transport>(&row, doors::bind())
        .unwrap_or_else(|e| panic!("the ws door is refused: {e}"));
    let stated = plugin
        .context::<TransportFacts>()
        .cloned()
        .expect("the ws door states its facts");
    let opened = doors::Dispatched::open(
        plugin,
        &busbar_contract::transport::TransportSettings::default(),
    )
    .unwrap_or_else(|e| panic!("the ws door would not open: {e}"));
    (Arc::new(opened), stated)
}

fn established(door: &dyn FramerDoor) -> Established {
    Established {
        claim: door.facts().claims.first().map(ToString::to_string),
        scheme: Established::scheme_of(false),
        ..Established::default()
    }
}

/// Serve one accepted socket until the door ends the framing or the session handler is done.
pub async fn serve(
    door: Arc<dyn FramerDoor>,
    mut socket: tokio::net::TcpStream,
    reply: impl Fn(&[u8], bool) -> (Vec<u8>, bool, bool),
) {
    let est = established(door.as_ref());
    let Ok((mut framing, mut pending)) = Framing::begin(door, SIDE_ACCEPT, "", &est) else {
        return;
    };
    let mut buf = vec![0_u8; 64 * 1024];
    let mut message: Vec<u8> = Vec::new();
    let mut text = false;
    let mut deadline = None;
    let mut done = false;
    loop {
        if !pending.wire.is_empty() && socket.write_all(&pending.wire).await.is_err() {
            return;
        }
        if let Some(ns) = pending.deadline_ns {
            deadline = Some(instant_of(ns));
        }
        let pieces = std::mem::take(&mut pending.pieces);
        for piece in pieces {
            if piece.fields || piece.failed || piece.ends_stream() {
                continue;
            }
            if message.is_empty() {
                text = piece.text;
            }
            message.extend_from_slice(&piece.bytes);
            if !piece.end_of_frame {
                continue;
            }
            let whole = std::mem::take(&mut message);
            let (out, out_text, ends) = reply(&whole, text);
            match framing.emit(piece.stream, &out, true, out_text) {
                Ok(sent) => {
                    if !sent.wire.is_empty() && socket.write_all(&sent.wire).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
            if ends {
                done = true;
            }
        }
        if pending.ended || done {
            let closing = framing.finish(0);
            let _ = socket.write_all(&closing.wire).await;
            let _ = socket.shutdown().await;
            return;
        }
        let wait = deadline.map(|at| at.saturating_duration_since(std::time::Instant::now()));
        let read = async {
            match wait {
                Some(left) => tokio::time::timeout(left, socket.read(&mut buf)).await.ok(),
                None => Some(socket.read(&mut buf).await),
            }
        };
        pending = match read.await {
            None => {
                deadline = None;
                match framing.timer() {
                    Ok(y) => y,
                    Err(_) => return,
                }
            }
            Some(Ok(0) | Err(_)) => {
                let _ = framing.ingest(&[], true);
                return;
            }
            Some(Ok(n)) => match framing.ingest(&buf[..n], false) {
                Ok(y) => y,
                Err(_) => return,
            },
        };
    }
}
