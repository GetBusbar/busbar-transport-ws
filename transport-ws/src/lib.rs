// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **`busbar-transport-ws`**: the WebSocket transport as a `kind: transport` plugin on the MIN-3 interface
//! (`busbar-plugin-abi`, IF §8.7). It is a framer: core owns the listener, the socket and TLS, runs the HTTP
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
mod scan;
mod session;
mod settings;

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Out, Writer};
use busbar_plugin_abi::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Transport;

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

    /// A server and client framer: begin, ingest, emit, timer and (round 9) offer; it speaks `websocket`.
    fn describe(d: &mut Describe<'_>) {
        d.methods(tp::M_BEGIN | tp::M_INGEST | tp::M_EMIT | tp::M_TIMER | tp::M_OFFER)
            .facts(tp::FB_SERVER | tp::FB_CLIENT)
            .schema(SETTINGS_SCHEMA)
            .errors(ERRORS)
            .item_text(tag::D_PROTOCOL, "websocket");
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
        session.flush(h.mono_ns(), out)?;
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
        s.ingest(h, bytes.get())?;
        s.flush(h.mono_ns(), out)
    }

    /// A piece from core: a message fragment, the upgrade head (ROLE_CLIENT), or the close, reset and refusal
    /// pieces, each answered with the close frame its code maps to.
    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        stream: u64,
        piece: u32,
        arg: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.emit(h, stream, piece, arg, bytes.get())?;
        if piece == tp::E_CLOSE {
            s.flush_close(out);
            Ok(())
        } else {
            s.flush(h.mono_ns(), out)
        }
    }

    /// The WAKE_AT time passed: write what an earlier answer could not hold.
    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        s.timer(h)?;
        s.flush(h.mono_ns(), out)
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

busbar_plugin_abi::plugin!(Transport, Ws, former_names: "ws");
