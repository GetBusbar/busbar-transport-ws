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
const DEFAULT_MAX: u64 = 33_554_432;

/// The settings document: the one key, nothing else. Only an object is a settings document: `null`, unknown keys,
/// a repeated key and every other JSON shape are refused. Read by hand, not derived: a derived struct also takes a
/// JSON array (its elements in field order, a short one filling the defaults), so `[]` would read as the default.
struct Bag {
    max: u64,
}

const KEY: &str = "limits.request_body_max_bytes";

/// Exact `f64` value of `2^64`: any finite non-negative integral `f64` strictly below this fits
/// in `u64` without saturation.
const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0;

struct JsonU64(u64);

impl<'de> Deserialize<'de> for JsonU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonU64Visitor;

        impl Visitor<'_> for JsonU64Visitor {
            type Value = JsonU64;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a non-negative integer")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<JsonU64, E> {
                u64::try_from(v).map(JsonU64).map_err(|_| {
                    de::Error::invalid_value(de::Unexpected::Signed(v), &"a non-negative integer")
                })
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<JsonU64, E> {
                Ok(JsonU64(v))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<JsonU64, E> {
                if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v < U64_UPPER_BOUND_F64 {
                    Ok(JsonU64(v as u64))
                } else {
                    Err(de::Error::invalid_value(
                        de::Unexpected::Float(v),
                        &"a non-negative integer within u64 range",
                    ))
                }
            }
        }

        deserializer.deserialize_u64(JsonU64Visitor)
    }
}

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
            max = Some(map.next_value::<JsonU64>()?.0);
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
        return Err(refuse(format!("{KEY} must be at least 1")));
    }
    Ok(usize::try_from(bag.max).unwrap_or(usize::MAX))
}

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod tests;
