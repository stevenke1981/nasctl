//! How parameters and answers look on the wire.
use crate::error::{Error, Result};
use serde_json::{Map, Value};
use std::io::{Read, Write};

/// Largest JSON answer that is read into memory.
const MAX_JSON: u64 = 64 * 1024 * 1024;

/// One entry of `SYNO.API.Info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiInfo {
    pub path: String,
    pub min: u32,
    pub max: u32,
    /// DSM decodes every form value of this API as JSON.
    pub json: bool,
}

impl ApiInfo {
    /// `None` for an entry without a path or a version.
    pub fn read(v: &Value) -> Option<Self> {
        let number = |key: &str| crate::model::number(v, key).and_then(|n| u32::try_from(n).ok());
        let max = number("maxVersion")?;
        Some(ApiInfo {
            path: v["path"].as_str()?.to_string(),
            min: number("minVersion").unwrap_or(1).min(max),
            max,
            json: v["requestFormat"] == "JSON",
        })
    }
    /// The value as DSM expects it in a form field; `None`: leave the field out.
    pub fn encode(&self, value: &Value) -> Option<String> {
        match value {
            _ if self.json => Some(value.to_string()),
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        }
    }
    pub fn encode_all(&self, params: &Map<String, Value>) -> Vec<(String, String)> {
        let pairs = params.iter();
        pairs
            .filter_map(|(k, v)| Some((k.clone(), self.encode(v)?)))
            .collect()
    }
}

/// `application/x-www-form-urlencoded`, for bodies and URL queries.
pub fn form<K: AsRef<str>, V: AsRef<str>>(pairs: &[(K, V)]) -> String {
    let mut out = String::new();
    for (key, value) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        escape(key.as_ref(), &mut out);
        out.push('=');
        escape(value.as_ref(), &mut out);
    }
    out
}

fn escape(text: &str, out: &mut String) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

pub fn dsm_error(api: &str, method: &str, code: i64, details: Value) -> Error {
    Error::Dsm {
        api: api.into(),
        method: method.into(),
        code,
        details,
    }
}

/// The `error` of a failed answer, if `v` is one.
fn failure(api: &str, method: &str, v: &Value) -> Option<Error> {
    if v["success"] != false {
        return None;
    }
    let code = v["error"]["code"].as_i64()?;
    Some(dsm_error(api, method, code, v["error"]["errors"].clone()))
}

/// Reads `{"success": ..., "data": ...}`. `status` is the HTTP status.
pub fn envelope(api: &str, method: &str, status: u16, body: impl Read) -> Result<Value> {
    envelope_up_to(MAX_JSON, api, method, status, body)
}

fn envelope_up_to(
    limit: u64,
    api: &str,
    method: &str,
    status: u16,
    body: impl Read,
) -> Result<Value> {
    let failed = |what: &str| Error::failed(format!("{api} {method}: {what}"));
    let mut bytes = Vec::new();
    body.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| interrupted(api, method, &e))?;
    if bytes.len() as u64 > limit {
        return Err(failed("the answer is too large"));
    }
    let parsed = serde_json::from_slice::<Value>(&bytes);
    let parsed = match parsed {
        Ok(v) => v,
        Err(_) if !(200..300).contains(&status) => {
            return Err(failed(&format!("DSM answered with HTTP status {status}")));
        }
        Err(_) => return Err(failed("the answer is not JSON; is this address a DSM?")),
    };
    if let Some(e) = failure(api, method, &parsed) {
        return Err(e);
    }
    if parsed["success"] != true {
        return Err(failed("the answer says neither success nor an error code"));
    }
    match parsed {
        Value::Object(mut o) => Ok(o.remove("data").unwrap_or_default()),
        _ => Ok(Value::Null),
    }
}

/// The connection broke or timed out while an answer was being read.
pub fn interrupted(api: &str, method: &str, e: &std::io::Error) -> Error {
    Error::Unreachable(format!(
        "{api} {method}: the answer broke off: {}",
        root_cause(e)
    ))
}

/// The innermost reason. The outer ones of the HTTP client add nothing, and their URL must
/// not be shown.
pub fn root_cause(e: &(dyn std::error::Error + 'static)) -> String {
    let mut e = e;
    loop {
        // An `io::Error` made from another error hides it from `source`.
        let inner = e
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
            .map(|b| b as &(dyn std::error::Error + 'static));
        match inner.or_else(|| e.source()) {
            Some(next) => e = next,
            None => return e.to_string(),
        }
    }
}

/// Whether more bytes could still turn this into `{"error": ...}` or `{"success": ...}`.
fn may_be_failure(start: &[u8]) -> bool {
    let text: Vec<u8> = start
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .take(10)
        .collect();
    [&b"{\"error\":"[..], &b"{\"success\""[..]]
        .iter()
        .any(|key| key.starts_with(&text) || text.starts_with(key))
}

/// Copies a raw answer to `to`. DSM reports errors as JSON with status 200 here too, so a body
/// that may be such a report is held back until that is clear. An `attachment` is a file.
pub fn copy(
    api: &str,
    method: &str,
    attachment: bool,
    mut body: impl Read,
    to: &mut dyn Write,
) -> Result<u64> {
    const LARGEST_REPORT: usize = 64 * 1024;
    let mut buffer = vec![0; 64 * 1024];
    let mut held = Vec::new();
    let mut holding = !attachment;
    let mut total = 0;
    loop {
        let n = match body.read(&mut buffer) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(interrupted(api, method, &e)),
        };
        if n == 0 {
            break;
        }
        if holding {
            held.extend_from_slice(&buffer[..n]);
            if held.len() <= LARGEST_REPORT && may_be_failure(&held) {
                continue;
            }
            holding = false;
            to.write_all(&held)?;
            total += held.len() as u64;
            held = Vec::new();
        } else {
            to.write_all(&buffer[..n])?;
            total += n as u64;
        }
        to.flush()?;
    }
    if !held.is_empty() {
        let report = serde_json::from_slice::<Value>(&held).ok();
        if let Some(e) = report.and_then(|v| failure(api, method, &v)) {
            return Err(e);
        }
        to.write_all(&held)?;
        total += held.len() as u64;
    }
    to.flush()?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn api(json: bool) -> ApiInfo {
        ApiInfo {
            path: "entry.cgi".into(),
            min: 1,
            max: 2,
            json,
        }
    }

    #[test]
    fn values_follow_the_request_format() {
        let shown = |json, v: Value| api(json).encode(&v);
        assert_eq!(shown(true, json!("a")).unwrap(), "\"a\"");
        assert_eq!(
            shown(true, json!("{\"a\":1}")).unwrap(),
            "\"{\\\"a\\\":1}\""
        );
        assert_eq!(shown(true, json!(null)).unwrap(), "null");
        assert_eq!(shown(false, json!("a")).unwrap(), "a");
        assert_eq!(shown(false, json!(["a", 1])).unwrap(), "[\"a\",1]");
        assert_eq!(shown(false, json!(true)).unwrap(), "true");
        assert_eq!(shown(false, json!(null)), None);
    }

    #[test]
    fn api_entries_may_be_odd() {
        let v = json!({"path": "entry.cgi", "minVersion": "1", "maxVersion": 3});
        let info = ApiInfo::read(&v).unwrap();
        assert_eq!((info.min, info.max, info.json), (1, 3, false));
        assert_eq!(ApiInfo::read(&json!({"maxVersion": 3})), None);
        assert_eq!(ApiInfo::read(&json!({"path": "entry.cgi"})), None);
    }

    #[test]
    fn forms_are_escaped() {
        assert_eq!(
            form(&[("a b", "1&2=3+硬"), ("c", "")]),
            "a%20b=1%262%3D3%2B%E7%A1%AC&c="
        );
    }

    #[test]
    fn answers() {
        let read = |status, body: &str| envelope_up_to(60, "A", "m", status, body.as_bytes());
        assert_eq!(
            read(200, r#"{"success":true,"data":[1]}"#).unwrap(),
            json!([1])
        );
        assert_eq!(read(200, r#"{"success":true}"#).unwrap(), Value::Null);
        let e = read(
            200,
            r#"{"error":{"code":105,"errors":{"a":1}},"success":false}"#,
        );
        match e.unwrap_err() {
            Error::Dsm { code, details, .. } => {
                assert_eq!((code, details), (105, json!({"a": 1})));
            }
            e => panic!("{e}"),
        }
        let text = |status, body: &str| read(status, body).unwrap_err().to_string();
        assert!(text(500, "<html>").contains("500"));
        assert!(text(200, "<html>").contains("not JSON"));
        assert!(text(200, "{}").contains("neither"));
        assert!(text(200, r#"{"success":false}"#).contains("neither"));
        assert!(text(200, &" ".repeat(61)).contains("too large"));
    }

    /// Hands out one byte at a time, like a slow stream.
    struct Slow<'a>(&'a [u8]);
    impl Read for Slow<'_> {
        fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(&mut to[..1])
        }
    }

    #[test]
    fn raw_answers_are_copied_and_error_reports_are_not() {
        let report = r#"{ "error": {"code": 408}, "success": false }"#;
        let run = |attachment, body: &str| {
            let mut out = Vec::new();
            let r = copy("A", "m", attachment, Slow(body.as_bytes()), &mut out);
            (r, String::from_utf8(out).unwrap())
        };
        let (r, out) = run(false, report);
        assert!(matches!(r, Err(Error::Dsm { code: 408, .. })));
        assert_eq!(out, "");
        for (attachment, body) in [
            (true, report),
            (false, ""),
            (false, "{"),
            (false, "plain text"),
            (false, r#"{"error":"a log line"}"#),
            (false, r#"{"event":"start"}"#),
        ] {
            let (r, out) = run(attachment, body);
            assert_eq!((r.unwrap(), out.as_str()), (body.len() as u64, body));
        }
        assert!(
            !may_be_failure(br#"{"event"#),
            "a stream must not be held back"
        );
    }
}
