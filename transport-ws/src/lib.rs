// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 6455 WebSocket transport plugin (`busbar-transport-ws`).
//! Frames adopted server upgrades and dialled `ws`/`wss` client streams; core owns sockets and TLS.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

// busbar:request-path
mod cold;
// Off the request path: connection-opening HTTP/1.1 upgrade handshake.
mod handshake;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod parts;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod scan;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod session;
mod settings;

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::HostExt as _;
use busbar_plugin_sdk::typed::transport::{
    scheme, Conn, Declare, Emit, Methods, Role, Sides, Sink, Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Plugin};

pub use session::Session;

/// Error numbers raised by this plugin, strictly ascending (see `docs/diagnostics.json`).
pub const ERRORS: &[u16] = &[ERROR_SETTINGS_REFUSED];

pub(crate) const ERROR_SETTINGS_REFUSED: u16 = 7160;

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// Opened WebSocket transport instance with a positive per-message byte ceiling.
#[derive(Debug)]
pub struct Ws {
    max_message_bytes: usize,
}

impl Plugin for Ws {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let max_message_bytes = settings::load(settings)?;
        Ok(Ws { max_message_bytes })
    }
}

impl Transport for Ws {
    type Session = Session;

    fn declare(d: &mut Declare<'_, '_>) {
        d.methods(
            Methods::BEGIN | Methods::INGEST | Methods::EMIT | Methods::TIMER | Methods::OFFER,
        )
        .sides(Sides::SERVER | Sides::CLIENT)
        .schema(SETTINGS_SCHEMA)
        .errors(ERRORS)
        .protocol(UPGRADE_WORD);
        for (name, port, flags) in SCHEMES {
            d.scheme(name, port, flags);
        }
        d.upgrade_word(UPGRADE_WORD).messages();
        for name in OWNED_HEAD {
            d.owned_head(name);
        }
    }

    fn begin(&self, cx: Ctx<'_>, conn: &Conn<'_>, out: &mut Wire<'_, '_>) -> Result<Session, Fail> {
        let h = cx.services();
        let mut session = match conn.role() {
            Role::Server if conn.upgraded() => {
                Session::accept(h, conn.head(), conn.leftover(), self.max_message_bytes)?
            }
            Role::Server => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "ws: a websocket conn begins only from an upgrade",
                ))
            }
            Role::Client => Session::dialled(self.max_message_bytes),
            _ => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "ws: a framer for stream conns only, not datagram sessions",
                ))
            }
        };
        // Emit SESSION first (single-stream, no multiplexing), then flush initial wire output.
        out.session(false, 0, 0)?;
        session.flush(h, out);
        Ok(session)
    }

    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let h = cx.services();
        ingest_into(h, || h.mono_ns(), s, rx, out)
    }

    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let h = cx.services();
        let (lent, n) = e.lend::<3>();
        s.emit(h, e.pieces, e.arg, &lent[..n])?;
        if e.pieces == parts::piece::CLOSE {
            s.flush_close(out);
        } else {
            s.flush(h, out);
        }
        Ok(())
    }

    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        let h = cx.services();
        timer_into(h, || h.mono_ns(), s, out)
    }

    fn offer(&self, _cx: Ctx<'_>, role: Role, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        match role {
            Role::Client => out
                .alpn("http/1.1")
                .map_err(|_| Fail::failed(failed::F_LIMIT)),
            Role::Server => Ok(()),
            _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
        }
    }
}

/// Emit `TAKEN` before flushing so core closes on any unframed residue.
pub(crate) fn ingest_into(
    h: &impl session::Crypto,
    now_ns: impl FnMut() -> u64,
    s: &mut Session,
    rx: &[u8],
    out: &mut impl Sink,
) -> Result<(), Fail> {
    let taken = s.ingest(h, rx)?;
    parts::taken(out, taken)?;
    s.flush_with(now_ns, out);
    Ok(())
}

/// Emit `TAKEN 0` before flushing queued timer output.
pub(crate) fn timer_into(
    h: &impl session::Crypto,
    now_ns: impl FnMut() -> u64,
    s: &mut Session,
    out: &mut impl Sink,
) -> Result<(), Fail> {
    s.timer(h)?;
    parts::taken(out, 0)?;
    s.flush_with(now_ns, out);
    Ok(())
}

busbar_plugin_sdk::typed_plugin!(Transport, Ws, former_names: "ws");

/// URL schemes served by this transport with default ports and flags.
pub const SCHEMES: [(&str, u32, u32); 2] = [("ws", 80, 0), ("wss", 443, scheme::TLS)];

/// HTTP Upgrade token handled by this transport.
pub const UPGRADE_WORD: &str = "websocket";

/// Handshake headers written by this transport rather than forwarded by core.
pub const OWNED_HEAD: [&str; 4] = handshake::HANDSHAKE_NAMES;
