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
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod handshake;
mod parts;
mod scan;
mod session;
mod settings;

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::HostExt as _;
use busbar_plugin_sdk::typed::transport::{
    scheme, Conn, Declare, Emit, Methods, Role, Sides, Sink, Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Plugin};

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

impl Plugin for Ws {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    /// Reads the settings. No Need: this transport opens no socket of its own. `check` is the same parse: a framer
    /// states no endpoint, core owns every socket.
    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let max_message_bytes = settings::load(settings)?;
        Ok(Ws { max_message_bytes })
    }
}

impl Transport for Ws {
    type Session = Session;

    /// A server and client framer: begin, ingest, emit, timer and offer; it speaks `websocket`. Then what core
    /// reads instead of knowing this protocol: the schemes, the upgrade word, that it frames messages, and the head
    /// fields it writes itself on an opening.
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

    /// Server, upgraded: validate the upgrade head, answer the 101, serve stream 1. Client: a conn core dialled;
    /// nothing goes out until `emit(E_HEAD)`.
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
        // SESSION first: one stream, no multiplexing. Then what `begin` owes the far end (an accepted
        // upgrade's 101, a part on stream 1, control).
        out.session(false, 0, 0)?;
        session.flush(h, out);
        Ok(session)
    }

    /// Bytes read from the conn (empty = EOF): whole messages become stream bodies on stream 1.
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

    /// A piece from core. A deferred terminal ends the stream's output here and leaves the connection's
    /// close frame to E_CLOSE. This session stated no multiplexing, so it is never given credit.
    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let h = cx.services();
        // At most three pieces of a set carry bytes (HEAD, BODY, TRAILERS): borrowed, on the stack.
        let (lent, n) = e.lend::<3>();
        s.emit(h, e.pieces, e.arg, &lent[..n])?;
        if e.pieces == parts::piece::CLOSE {
            s.flush_close(out);
        } else {
            s.flush(h, out);
        }
        Ok(())
    }

    /// The wake time passed: write what an earlier answer could not hold (TAKEN 0 first: a timer has no input).
    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        let h = cx.services();
        s.timer(h)?;
        parts::taken(out, 0)?;
        s.flush(h, out);
        Ok(())
    }

    /// The ALPN ids the dial offers: `http/1.1` (a websocket upgrade is an HTTP/1.1 exchange). The accepted
    /// side is an adopted conn, so it advertises none.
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

/// Row 18: the session states what it consumed, first. `Session::ingest` writes nothing to `out`; bytes it
/// will never frame are not taken, and core closes on the residue. An error owes no TAKEN.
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

busbar_plugin_sdk::typed_plugin!(Transport, Ws, former_names: "ws");

/// The URL schemes this transport serves, with their default ports and scheme flags.
pub const SCHEMES: [(&str, u32, u32); 2] = [("ws", 80, 0), ("wss", 443, scheme::TLS)];

/// The HTTP upgrade token this transport takes a conn over for.
pub const UPGRADE_WORD: &str = "websocket";

/// The head fields this transport writes itself on an opening; core neither forwards nor judges them.
pub const OWNED_HEAD: [&str; 4] = handshake::HANDSHAKE_NAMES;
