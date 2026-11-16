// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one setting this transport reads: the message ceiling. One parse for `open` and `check`, so the DRY_RUN
//! answer is exactly what `open` accepts (IF §7.2). It runs once per open or reconfigure, never per message,
//! so it is a cold module.

use busbar_plugin_abi::fail::{refused, Fail};
use serde::Deserialize;

use crate::ERROR_SETTINGS_REFUSED;

/// The message ceiling a settings document that names none gets: 32 MiB, as 1.5.5's transport body limit.
pub(crate) const DEFAULT_MAX: u64 = 33_554_432;

/// The settings document: the one key, nothing else. `null` and unknown keys are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag {
    #[serde(rename = "limits.request_body_max_bytes", default = "default_max")]
    max: u64,
}

fn default_max() -> u64 {
    DEFAULT_MAX
}

/// Read the settings (empty bytes mean `{}`): the message ceiling in bytes. A refusal is REFUSED R_CONFIG naming
/// the cause, with the plugin's error number 7160.
pub(crate) fn load(bytes: &[u8]) -> Result<usize, Fail> {
    let refuse = |why: String| {
        Fail::refused_because(refused::R_CONFIG, format!("ws: {why}"))
            .with_error(ERROR_SETTINGS_REFUSED)
    };
    let bag: Bag = if bytes.iter().all(u8::is_ascii_whitespace) {
        Bag { max: DEFAULT_MAX }
    } else {
        sonic_rs::from_slice(bytes).map_err(|e| refuse(e.to_string()))?
    };
    if bag.max == 0 {
        return Err(refuse(
            "limits.request_body_max_bytes must be at least 1".to_owned(),
        ));
    }
    Ok(usize::try_from(bag.max).unwrap_or(usize::MAX))
}

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod tests;
