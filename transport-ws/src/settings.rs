// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Settings parser shared by `open` and `check` (dry-run).

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::json;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::Deserialize;

use crate::ERROR_SETTINGS_REFUSED;

/// Default per-message ceiling (32 MiB).
const DEFAULT_MAX: u64 = 33_554_432;

/// Parsed manually instead of `#[derive(Deserialize)]` so JSON arrays (`[]`), `null`,
/// unknown keys, and duplicate keys are rejected.
struct Bag {
    has_max: bool,
}

const KEY: &str = "limits.request_body_max_bytes";

struct JsonNum;

impl<'de> Deserialize<'de> for JsonNum {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonNumVisitor;

        impl Visitor<'_> for JsonNumVisitor {
            type Value = JsonNum;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a non-negative integer")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<JsonNum, E> {
                if v >= 0 {
                    Ok(JsonNum)
                } else {
                    Err(de::Error::invalid_value(
                        de::Unexpected::Signed(v),
                        &"a non-negative integer",
                    ))
                }
            }

            fn visit_u64<E: de::Error>(self, _v: u64) -> Result<JsonNum, E> {
                Ok(JsonNum)
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<JsonNum, E> {
                if v.is_finite() && v >= 0.0 {
                    Ok(JsonNum)
                } else {
                    Err(de::Error::invalid_value(
                        de::Unexpected::Float(v),
                        &"a non-negative integer within u64 range",
                    ))
                }
            }
        }

        deserializer.deserialize_u64(JsonNumVisitor)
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
        let mut has_max = false;
        while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if key != KEY {
                return Err(de::Error::unknown_field(&key, &[KEY]));
            }
            if has_max {
                return Err(de::Error::duplicate_field(KEY));
            }
            let _ = map.next_value::<JsonNum>()?;
            has_max = true;
        }
        Ok(Bag { has_max })
    }
}

fn extract_single_number(bytes: &[u8]) -> Option<&str> {
    let mut i = 0;
    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && matches!(bytes[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };
    skip_ws(&mut i);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    skip_ws(&mut i);
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = i.checked_add(2)?,
            b'"' => {
                i += 1;
                break;
            }
            _ => i += 1,
        }
    }
    skip_ws(&mut i);
    if bytes.get(i) != Some(&b':') {
        return None;
    }
    i += 1;
    skip_ws(&mut i);
    let start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'-' | b'+' | b'.' | b'e' | b'E'))
    {
        i += 1;
    }
    (i > start)
        .then(|| std::str::from_utf8(&bytes[start..i]).ok())
        .flatten()
}

/// Parse a non-negative JSON integer from its raw spelling without `f64` precision loss.
fn parse_exact_json_u64(raw: &str) -> Option<u64> {
    if raw.starts_with('-') {
        return None;
    }
    let (mantissa, exp) = match raw.find(['e', 'E']) {
        Some(pos) => (&raw[..pos], raw[pos + 1..].parse::<i64>().ok()?),
        None => (raw, 0_i64),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, f),
        None => (mantissa, ""),
    };
    let mut digits = Vec::with_capacity(int_part.len() + frac_part.len());
    digits.extend_from_slice(int_part.as_bytes());
    digits.extend_from_slice(frac_part.as_bytes());
    let first_nz = match digits.iter().position(|&b| b != b'0') {
        Some(pos) => pos,
        None => return Some(0),
    };
    let last_nz = digits.iter().rposition(|&b| b != b'0')?;
    let trailing_zeros = (digits.len() - 1 - last_nz) as i64;
    let scale = exp
        .checked_sub(i64::try_from(frac_part.len()).ok()?)?
        .checked_add(trailing_zeros)?;
    let scale = u32::try_from(scale).ok()?;
    let mut val: u64 = 0;
    for &b in &digits[first_nz..=last_nz] {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    for _ in 0..scale {
        val = val.checked_mul(10)?;
    }
    Some(val)
}

/// Parse the per-message byte ceiling (empty input uses `DEFAULT_MAX`).
pub(crate) fn load(bytes: &[u8]) -> Result<usize, Fail> {
    let refuse = |why: String| {
        Fail::refused_because(refused::R_CONFIG, format!("ws: {why}"))
            .with_error(ERROR_SETTINGS_REFUSED)
    };
    let max = if bytes.iter().all(u8::is_ascii_whitespace) {
        DEFAULT_MAX
    } else {
        let bag: Bag = json::parse(bytes).map_err(|e| refuse(e.to_string()))?;
        if bag.has_max {
            let raw = extract_single_number(bytes)
                .ok_or_else(|| refuse(format!("{KEY} must be a non-negative integer")))?;
            parse_exact_json_u64(raw).ok_or_else(|| {
                refuse(format!(
                    "{KEY} must be a non-negative integer within u64 range"
                ))
            })?
        } else {
            DEFAULT_MAX
        }
    };
    if max == 0 {
        return Err(refuse(format!("{KEY} must be at least 1")));
    }
    Ok(usize::try_from(max).unwrap_or(usize::MAX))
}

#[cfg(test)]
#[path = "tests/settings_tests.rs"]
mod tests;
