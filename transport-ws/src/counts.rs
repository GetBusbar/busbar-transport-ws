// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only occurrence counters. Each is per test thread, so tests running in parallel do not
//! see each other's counts. A test that counts reads a counter before and after the work.

use std::cell::Cell;

thread_local! {
    /// Parses of an accepted upgrade's opening head: the door's admission read, each round of
    /// the framer's request parser, and each run of the library's server handshake (which reads
    /// the head again).
    pub(crate) static OPENING_PARSES: Cell<usize> = const { Cell::new(0) };
    /// [`crate::transport::valid_opening_fields`] calls.
    pub(crate) static OPENING_FIELD_CHECKS: Cell<usize> = const { Cell::new(0) };
    /// Derivations of the 101 answer and its `Sec-WebSocket-Accept` key (SHA-1): the admission's
    /// acceptability check and each run of the library's server handshake.
    pub(crate) static ACCEPT_KEYS: Cell<usize> = const { Cell::new(0) };
}

/// Count one occurrence on `counter`.
pub(crate) fn bump(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    counter.with(|c| c.set(c.get() + 1));
}

/// The occurrences counted on `counter` so far on this thread.
pub(crate) fn get(counter: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
    counter.with(Cell::get)
}
