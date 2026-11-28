// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-transport-ws`**: the WebSocket transport as a `kind: transport` plugin on the MIN-3 interface
//! (`busbar-plugin-sdk`, IF §8.7). It is a framer: core owns the listener, the socket and TLS, runs the HTTP
//! upgrade on its own HTTP transport (IF §12.27), and hands this transport the adopted conn
//! (`begin` with CONN_UPGRADED and the request head) or, for an upstream `ws`/`wss` dial, the signed head to
//! write (`emit(E_HEAD)` on ROLE_CLIENT). One header, [`PLUGIN`], linked into the binary as a compiled-in row
//! or exported by the sibling `busbar-transport-ws-plugin` cdylib as its one symbol.
//!
//! The one setting is the message ceiling, `limits.request_body_max_bytes`. No `unsafe` here: the image's one
//! `unsafe` token is the SDK's own `export!` in the cdylib crate.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod handshake;
mod parts;
mod scan;
mod session;
mod settings;

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Writer};
use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::Transport;

pub use session::Session;

/// The error numbers this plugin raises (D_ERRORS; the docs are `docs/diagnostics.json`): a settings document
/// `check` or `open` refused. Strictly ascending.
pub const ERRORS: &[u16] = &[ERROR_SETTINGS_REFUSED];

/// 7160: the settings were refused (an unknown key, a ceiling that is not an unsigned integer of at least 1).
pub(crate) const ERROR_SETTINGS_REFUSED: u16 = 7160;

/// The settings schema (D_SCHEMA): every shape `check` accepts.
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// One opened `ws` transport: the message ceiling every conn it begins is built with (`0` is never held: the
/// ceiling is at least 1).
#[derive(Debug)]
pub struct Ws {
    max_message_bytes: usize,
}

impl Open for Ws {
    /// Reads the settings. No Need: this transport opens no socket of its own.
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let max_message_bytes = config.with(settings::load)?;
        Ok(Ws { max_message_bytes })
    }

    /// DRY_RUN: the same parse `open` does, no state. A framer states no endpoint: core owns every socket.
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        settings::load(config).map(|_| ())
    }

    /// A server and client framer: begin, ingest, emit, timer and offer; it speaks `websocket`.
    fn describe(d: &mut Describe<'_>) {
        d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_TIMER | tp::M_OFFER)
            .facts(tp::FB_SERVER | tp::FB_CLIENT)
            .schema(SETTINGS_SCHEMA)
            .errors(ERRORS)
            .item_text(tag::D_PROTOCOL, "websocket");
        declare(d);
    }
}

impl Transport for Ws {
    type Session = Session;

    /// ROLE_SERVER with CONN_UPGRADED: validate the upgrade head, answer the 101 (WRITE), serve stream 1.
    /// ROLE_CLIENT: a conn core dialled; nothing goes out until `emit(E_HEAD)`.
    fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
        let mut session = match conn.role {
            tp::ROLE_SERVER if conn.flags & tp::CONN_UPGRADED != 0 => Session::accept(
                h,
                conn.head.get(),
                conn.leftover.get(),
                self.max_message_bytes,
            )?,
            tp::ROLE_SERVER => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: a websocket conn begins only from an upgrade",
                ))
            }
            tp::ROLE_CLIENT => Session::dialled(self.max_message_bytes),
            _ => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "ws: a framer for stream conns only, not datagram sessions",
                ))
            }
        };
        // SESSION first: one stream, no multiplexing. Then what `begin` owes the far end (an accepted
        // upgrade's 101, a part on stream 1, control).
        parts::session(out)?;
        session.flush(h, out);
        Ok(session)
    }

    /// Bytes read from the conn (empty = EOF): whole messages become STREAM_BODY on stream 1.
    fn ingest(
        &self,
        h: &Host,
        s: &mut Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // Row 18: the session states what it consumed, and it states that first. `Session::ingest` writes nothing
        // to `out`, so the one TAKEN is the answer's first record; bytes it will never frame (behind a close
        // frame or a failure, behind a finished answer, at a session that reads nothing) are not taken, and core
        // closes on the residue. An error owes no TAKEN.
        let taken = s.ingest(h, bytes.get())?;
        parts::taken(out, taken)?;
        s.flush(h, out);
        Ok(())
    }

    /// A piece from core. A deferred terminal ends the stream's output here and leaves the connection's
    /// close frame to E_CLOSE.
    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        _stream: u64,
        pieces: u32,
        arg: u32,
        _credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // This session stated no S_MULTIPLEX, so it is never given credit.
        let blobs = parts.get();
        // At most three pieces of a set carry bytes (HEAD, BODY, TRAILERS): borrowed, on the stack.
        let mut lent: [&[u8]; 3] = [&[]; 3];
        let n = blobs.len().min(lent.len());
        for (slot, blob) in lent.iter_mut().zip(blobs) {
            *slot = blob.get();
        }
        s.emit(h, pieces, arg, &lent[..n])?;
        if pieces == parts::piece::CLOSE {
            s.flush_close(out);
        } else {
            s.flush(h, out);
        }
        Ok(())
    }

    /// The WAKE_AT time passed: write what an earlier answer could not hold.
    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        // Row 18: a timer has no input: TAKEN 0, the answer's first record (`Session::timer` writes nothing to
        // `out`; an error owes no TAKEN).
        s.timer(h)?;
        parts::taken(out, 0)?;
        s.flush(h, out);
        Ok(())
    }

    /// The ALPN ids the dial offers: `http/1.1` (a websocket upgrade is an HTTP/1.1 exchange). The accepted
    /// side is an adopted conn, so it advertises none.
    fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        match role {
            tp::ROLE_CLIENT => out
                .put_text(tag::ALPN, "http/1.1")
                .map_err(|_| Fail::failed(failed::F_LIMIT)),
            tp::ROLE_SERVER => Ok(()),
            _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
        }
    }
}

busbar_plugin_sdk::plugin!(Transport, Ws, former_names: "ws");

/// The URL schemes this transport serves, with their default ports and SCH_* flags (D_SCHEME).
pub const SCHEMES: [(&str, u32, u32); 2] = [("ws", 80, 0), ("wss", 443, tp::SCH_TLS)];

/// The HTTP upgrade token this transport takes a conn over for (D_UPGRADE_WORD).
pub const UPGRADE_WORD: &str = "websocket";

/// What core reads instead of knowing this protocol: the schemes, the upgrade word, that it frames messages
/// (D_MESSAGES), and the head fields it writes itself on an opening (D_OWNED_HEAD).
fn declare(d: &mut Describe<'_>) {
    for (scheme, port, flags) in SCHEMES {
        let mut head = [0u8; 8];
        head[..4].copy_from_slice(&port.to_le_bytes());
        head[4..].copy_from_slice(&flags.to_le_bytes());
        d.item_parts(tag::D_SCHEME, &[&head, scheme.as_bytes()]);
    }
    d.item_text(tag::D_UPGRADE_WORD, UPGRADE_WORD);
    d.item(tag::D_MESSAGES, &[]);
    for name in OWNED_HEAD {
        d.item_text(tag::D_OWNED_HEAD, name);
    }
}

/// The head fields this transport writes itself on an opening; core neither forwards nor judges them (D_OWNED_HEAD).
pub const OWNED_HEAD: [&str; 4] = handshake::HANDSHAKE_NAMES;
