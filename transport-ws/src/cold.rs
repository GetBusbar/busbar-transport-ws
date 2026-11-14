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

/// An `ingest` refused because the upgrade's policy loan could not open: the words name the loan
/// error.
#[cold]
#[inline(never)]
pub(crate) fn loan_refused(
    error: &dyn std::fmt::Display,
) -> busbar_contract::abi::sdk::life::Refusal {
    busbar_contract::abi::sdk::life::Refusal::failed(ingest_refusal(error))
}

/// The 426 a WebSocket upgrade of an unsupported version is refused with: the host's refusal type
/// owns its field copies.
#[cold]
#[inline(never)]
pub(crate) fn upgrade_required() -> busbar_contract::abi::sdk::services::RefusalCopy {
    busbar_contract::abi::sdk::services::RefusalCopy {
        status: 426,
        fields: vec![
            ("sec-websocket-version".into(), b"13".to_vec()),
            ("upgrade".into(), b"websocket".to_vec()),
            ("connection".into(), b"Upgrade, close".to_vec()),
        ],
        body: Vec::new(),
    }
}

/// The 400 any other unacceptable upgrade opening is refused with.
#[cold]
#[inline(never)]
pub(crate) fn invalid_opening() -> busbar_contract::abi::sdk::services::RefusalCopy {
    busbar_contract::abi::sdk::services::RefusalCopy {
        status: 400,
        fields: vec![("connection".into(), b"close".to_vec())],
        body: Vec::new(),
    }
}
