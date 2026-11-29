// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The transport kind's words this image frames by: the part classes, the end marks and the emit pieces (the SDK's
//! typed transport writes the records), and the one answer it writes with its own refusal, TAKEN.

use busbar_plugin_sdk::fail::{failed, Fail};
pub(crate) use busbar_plugin_sdk::typed::transport::end::{
    CONTROL as WIRE_CONTROL, FAILED as END_FAILED, FLUSH as END_FLUSH, PAYLOAD as WIRE_PAYLOAD,
};
pub(crate) use busbar_plugin_sdk::typed::transport::piece;
use busbar_plugin_sdk::typed::transport::Sink;

/// Terminal emit argument from engine ABI 8bdc23b201: end stream output, retain the connection for E_CLOSE.
pub(crate) const E_DEFER_CLOSE: u32 = 1 << 31;

/// Row 18: the one TAKEN of an `ingest` or `timer` answer.
pub(crate) fn taken(out: &mut impl Sink, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "ws: an input longer than TAKEN can state")
    })?;
    out.taken(value).map_err(|_| Fail::failed(failed::F_LIMIT))
}
