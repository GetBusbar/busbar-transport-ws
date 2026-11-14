// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The WebSocket transport: duplex message frames over an HTTP upgrade.

#![deny(unsafe_code)]
#![deny(missing_docs)]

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
mod claims;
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
mod door;
// busbar:request-path
mod cold;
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
mod frame;
mod meta;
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
mod transport;

/// The transport axis entry the composition root folds for this wire — its key, the layers it
/// declares, and its door, which the root builds the wire from (the `transport-door` axis) and
/// opens on the one connector (the `connector-door` axis).
pub mod linked {
    pub use crate::door::{door, MACRO_DOOR};

    /// The row's registry key.
    pub const KEY: &str = crate::meta::KEY;
    /// The layers this wire declares it can be built over.
    pub const COMPOSES_OVER: &[&str] = crate::meta::COMPOSES_OVER;
    /// Whether this wire carries sessions.
    pub const SESSION: bool = crate::meta::SESSION;
}

/// Test-only occurrence counters: how many times a per-upgrade derivation ran, per test thread.
#[cfg(test)]
mod counts;

#[cfg(test)]
#[path = "tests/framer_tests.rs"]
mod framer_tests;

#[cfg(test)]
#[path = "tests/utf8_fail_fast_tests.rs"]
mod utf8_fail_fast_tests;

#[cfg(test)]
#[allow(unsafe_code)]
#[path = "tests/faults_tests.rs"]
mod faults_tests;

/// The validated entry and generated registration descriptor.
pub use door::{door, MACRO_DOOR};

// Source-owned integration tests are compiled only by the assembling host test harness.
