// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AUTOBAHN|TESTSUITE SUBJECT: this repo's `ws` door, framing every socket this test-only host
//! accepts on loopback, and echoing. No carrier plugin, no plane, no core binary.

#[path = "../../tests/support/host.rs"]
mod host;
use host::{open_ws, serve};

fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .with_writer(std::io::stderr)
        .init();
    let worker = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("ws-conformance-subject: no runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&worker, async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("ws-conformance-subject: bind failed");
        let (door, _) = open_ws();
        println!(
            "WS_SUBJECT_PORT={}",
            listener.local_addr().expect("address").port()
        );
        use std::io::Write;
        std::io::stdout().flush().ok();
        loop {
            match listener.accept().await {
                Ok((socket, _)) => {
                    tokio::task::spawn_local(serve(door.clone(), socket, |whole, text| {
                        (whole.to_vec(), text, false)
                    }));
                }
                Err(e) => {
                    eprintln!("ws-conformance-subject: accept error: {e:?}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });
}
