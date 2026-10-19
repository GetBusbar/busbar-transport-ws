// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport wire constants and `TAKEN` record helper.

use busbar_plugin_sdk::fail::{failed, Fail};
pub(crate) use busbar_plugin_sdk::typed::transport::end::{
    CONTROL as WIRE_CONTROL, FAILED as END_FAILED, FLUSH as END_FLUSH, PAYLOAD as WIRE_PAYLOAD,
};
pub(crate) use busbar_plugin_sdk::typed::transport::piece;
use busbar_plugin_sdk::typed::transport::Sink;

pub(crate) fn taken(out: &mut impl Sink, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "ws: an input longer than TAKEN can state")
    })?;
    out.taken(value).map_err(|_| Fail::failed(failed::F_LIMIT))
}
