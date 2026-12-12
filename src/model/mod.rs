//! Typed views of DSM answers that several commands use. Fields can be missing or `null` in
//! real answers, so nothing here fails because of one odd record.

pub mod advisories;
pub mod logs;
pub mod packages;
pub mod snapshots;
pub mod storage;
pub mod system;
pub mod version;

use serde_json::Value;

/// A string field, empty when missing; numbers are accepted.
pub(crate) fn text(v: &Value, key: &str) -> String {
    match &v[key] {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// A whole number field; DSM sends many of them as strings.
pub(crate) fn number(v: &Value, key: &str) -> Option<u64> {
    match &v[key] {
        Value::String(s) => s.trim().parse().ok(),
        n => n.as_u64(),
    }
}

pub(crate) fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}
