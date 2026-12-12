//! The webhook: where `alert --push` sends its JSON.
//!
//! The file named by `alert.webhook_file` holds `url` and `header`. Both are secrets (webhook
//! URLs carry a token, the header is usually `Authorization`): neither appears in an error
//! message, a log or the output.
use crate::config::Config;
use crate::error::{Error, Result};
use reqwest::Url;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use std::net::IpAddr;
use std::time::Duration;

/// Delivers one alert body. Abstracted so that tests need no network.
pub trait Sender {
    fn send(&self, body: &Value) -> Result<()>;
}

pub struct Webhook {
    url: Url,
    headers: HeaderMap,
    client: reqwest::blocking::Client,
}

impl std::fmt::Debug for Webhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Webhook(***)")
    }
}

fn bad(why: &str) -> Error {
    Error::Usage(format!("the webhook file is not usable: {why}"))
}

impl Webhook {
    pub fn from_config(config: &Config) -> Result<Self> {
        let file = config.alert.webhook_file.trim();
        if file.is_empty() {
            return Err(Error::need(
                "--push needs alert.webhook_file in the configuration",
                &["alert.webhook_file"],
            ));
        }
        let text = std::fs::read_to_string(file)
            .map_err(|e| Error::Usage(format!("cannot read the webhook file {file}: {e}")))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(text).map_err(|_| bad("it is not JSON"))?;
        let url = v["url"].as_str().ok_or_else(|| bad("it has no \"url\""))?;
        let url = Url::parse(url.trim()).map_err(|_| bad("\"url\" is not a URL"))?;
        let host = url
            .host_str()
            .unwrap_or_default()
            .trim_matches(['[', ']'])
            .to_string();
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback());
        match url.scheme() {
            "https" => {}
            "http" if loopback => {}
            _ => return Err(bad("\"url\" must be https (http only for localhost)")),
        }
        let mut headers = HeaderMap::new();
        match &v["header"] {
            Value::Null => {}
            Value::String(s) => {
                let (name, value) = s
                    .split_once(':')
                    .ok_or_else(|| bad("\"header\" must be \"Name: value\""))?;
                add_header(&mut headers, name, value)?;
            }
            Value::Object(o) => {
                for (name, value) in o {
                    let value = value
                        .as_str()
                        .ok_or_else(|| bad("a header value must be text"))?;
                    add_header(&mut headers, name, value)?;
                }
            }
            _ => return Err(bad("\"header\" must be text or an object")),
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .user_agent("nasctl")
            .build()
            .map_err(|e| {
                Error::failed(format!(
                    "cannot prepare the webhook client: {}",
                    e.without_url()
                ))
            })?;
        Ok(Webhook {
            url,
            headers,
            client,
        })
    }

    /// Only the host, for messages.
    pub fn host(&self) -> String {
        self.url.host_str().unwrap_or("?").to_string()
    }
}

fn add_header(map: &mut HeaderMap, name: &str, value: &str) -> Result<()> {
    let name = HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|_| bad("a header name is not valid"))?;
    let mut value =
        HeaderValue::from_str(value.trim()).map_err(|_| bad("a header value is not valid"))?;
    value.set_sensitive(true);
    map.insert(name, value);
    Ok(())
}

impl Sender for Webhook {
    fn send(&self, body: &Value) -> Result<()> {
        let bytes = serde_json::to_vec(body).map_err(|e| Error::failed(e.to_string()))?;
        let answer = self
            .client
            .post(self.url.clone())
            .headers(self.headers.clone())
            .body(bytes)
            .send()
            .map_err(|e| {
                Error::failed(format!(
                    "the webhook at {} did not answer: {}",
                    self.host(),
                    e.without_url()
                ))
            })?;
        let status = answer.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Error::failed(format!(
                "the webhook at {} answered {status}",
                self.host()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn only_https_or_loopback_and_no_secret_in_errors() {
        for ok in [
            r#"{"url": "https://hooks.example.com/T0/secret-token"}"#,
            r#"{"url": "http://127.0.0.1:8080/x", "header": "Authorization: Bearer abc"}"#,
            r#"{"url": "http://[::1]:8080/x", "header": {"X-Key": "k"}}"#,
            r#"{"url": "http://localhost/x"}"#,
        ] {
            assert!(Webhook::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            r#"{"url": "http://hooks.example.com/secret-token"}"#,
            r#"{"url": "http://192.0.2.5/secret-token"}"#,
            r#"{"url": "ftp://127.0.0.1/secret-token"}"#,
            r#"{"url": "secret-token"}"#,
            r#"{"header": "Authorization: Bearer secret-token"}"#,
            r#"{"url": "https://h.example/x", "header": "Bearer secret-token"}"#,
            r#"{"url": "https://h.example/x", "header": 5}"#,
            "not json secret-token",
        ] {
            let e = Webhook::parse(bad).unwrap_err().to_string();
            assert!(!e.contains("secret-token"), "{e}");
            assert!(Webhook::parse(bad).is_err(), "{bad}");
        }
        let hook = Webhook::parse(
            r#"{"url": "https://h.example/secret-token", "header": "A: secret-header"}"#,
        )
        .unwrap();
        assert!(!format!("{hook:?}").contains("secret"));
        assert_eq!(hook.host(), "h.example");
    }

    /// A one-shot HTTP server: returns the request it got and answers with `status`.
    fn serve(status: u16) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let reply =
                format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            s.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        (format!("http://127.0.0.1:{port}/hook"), handle)
    }

    #[test]
    fn posts_json_with_the_header_and_reports_failures_without_the_url() {
        let (url, server) = serve(200);
        let hook = Webhook::parse(&format!(
            r#"{{"url": "{url}", "header": "Authorization: Bearer abc"}}"#
        ))
        .unwrap();
        hook.send(&serde_json::json!({"nas": "n"})).unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /hook "), "{request}");
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer abc"),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        assert!(request.ends_with(r#"{"nas":"n"}"#), "{request}");

        let (url, server) = serve(500);
        let hook = Webhook::parse(&format!(r#"{{"url": "{url}"}}"#)).unwrap();
        let e = hook.send(&serde_json::json!({})).unwrap_err().to_string();
        server.join().unwrap();
        assert!(e.contains("500"), "{e}");
        assert!(!e.contains("/hook"), "{e}");

        // Nobody listens: the error does not carry the URL.
        let hook = Webhook::parse(r#"{"url": "http://127.0.0.1:9/secret-token"}"#).unwrap();
        let e = hook.send(&serde_json::json!({})).unwrap_err().to_string();
        assert!(!e.contains("secret-token"), "{e}");
    }
}
