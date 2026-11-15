// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AUTOBAHN|TESTSUITE SUBJECT (SDK-SAFE-TEST-HOST §11.1-11.6): this repo's own `ws` door, linked
//! and as the cdylib core admits, each image served on its own loopback listener by the facade's
//! stream target through the loader's real admission and dispatcher. It echoes every whole message
//! (text stays text) and judges nothing: the bytes are the suite's to judge.
//!
//! `ws_target --ready-file F [--images both|cdylib|linked] [--listen IP[:PORT]]` prints one
//! `BUSBAR_TARGET {json}` line and writes `F`; it serves until stdin closes. `--mutant` serves
//! the negative-control leg: the linked door with one wire byte of its first EMIT flipped, which
//! Autobahn must report as a failure (§11.6; the cdylib image stays the real cdylib, so that leg
//! runs with `--images linked`).

use busbar_contract::abi::transport::slot;
use busbar_plugin_test::target::stream::Framer;
use busbar_plugin_test::target::Target;
use busbar_plugin_test::{Host, Mutant};
use busbar_transport_ws_plugin::door;

fn main() -> std::process::ExitCode {
    Target::new(
        Framer::new("busbar_transport_ws_plugin", door, || {
            Host::new(busbar_contract::services::test_caller_binding())
        })
        .facts(|f| {
            f.claim("ws");
        })
        .mutant(Mutant::corrupting(door, slot::EMIT, 1)),
    )
    .main()
}
