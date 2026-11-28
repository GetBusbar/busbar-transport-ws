// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one setting this transport reads: the message ceiling. One parse for `open` and `check`, so the DRY_RUN
//! answer is exactly what `open` accepts (IF §7.2). It runs once per open or reconfigure, never per message,
//! so it is a cold module.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use crate::ERROR_SETTINGS_REFUSED;

/// The message ceiling a settings document that names none gets: 32 MiB, as 1.5.5's transport body limit.
pub(crate) const DEFAULT_MAX: u64 = 33_554_432;

/// The settings document: the one key, nothing else. Only an object is a settings document: `null`, unknown keys,
/// a repeated key and every other JSON shape are refused. Read by hand, not derived: a derived struct also takes a
/// JSON array (its elements in field order, a short one filling the defaults), so `[]` would read as the default.
struct Bag {
    max: u64,
}

const KEY: &str = "limits.request_body_max_bytes";

impl<'de> Deserialize<'de> for Bag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(BagVisitor)
    }
}

struct BagVisitor;

impl<'de> Visitor<'de> for BagVisitor {
    type Value = Bag;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a settings object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Bag, A::Error> {
        let mut max = None;
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if key != KEY {
                return Err(de::Error::unknown_field(&key, &[KEY]));
            }
            if max.is_some() {
                return Err(de::Error::duplicate_field(KEY));
            }
            max = Some(map.next_value::<u64>()?);
        }
        Ok(Bag {
            max: max.unwrap_or(DEFAULT_MAX),
        })
    }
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
        json::parse(bytes).map_err(|e| refuse(e.to_string()))?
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
