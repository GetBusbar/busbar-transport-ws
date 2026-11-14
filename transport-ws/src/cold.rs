// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules: the refusal texts the door words only when an op
//! is refused, kept out of line and outside the request-path marker. Nothing here runs for an op
//! that succeeds.

/// The words of a `begin` refused because its initial loans did not read.
#[cold]
#[inline(never)]
pub(crate) fn begin_refusal(error: &dyn std::fmt::Display) -> String {
    format!("begin: {error}")
}

/// The words of an `ingest` refused by the upgrade admission.
#[cold]
#[inline(never)]
pub(crate) fn ingest_refusal(error: &dyn std::fmt::Display) -> String {
    format!("ingest: {error}")
}
