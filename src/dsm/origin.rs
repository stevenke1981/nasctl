//! A DSM address such as `https://192.0.2.10:5001`.
use crate::error::{Error, Result};
use reqwest::Url;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(Url);

impl Origin {
    /// The text is never repeated in the error: it could be `https://user:password@host`.
    pub fn parse(text: &str) -> Result<Self> {
        let bad = || {
            Error::Usage(
                "a NAS address must look like https://192.0.2.10:5001, without user name, path \
                 or query"
                    .into(),
            )
        };
        let url = Url::parse(text.trim()).map_err(|_| bad())?;
        let plain = matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.path() == "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none();
        if plain { Ok(Origin(url)) } else { Err(bad()) }
    }
    pub fn is_https(&self) -> bool {
        self.0.scheme() == "https"
    }
    /// Without brackets for IPv6.
    pub fn host(&self) -> &str {
        let host = self.0.host_str().unwrap_or_default();
        host.trim_start_matches('[').trim_end_matches(']')
    }
    /// The URL of a file below `/webapi/`. `path` comes from the NAS, so anything that would
    /// lead elsewhere is refused.
    pub fn webapi(&self, path: &str) -> Result<Url> {
        let odd = path.is_empty()
            || path.starts_with('/')
            || path.split('/').any(|p| p == "..")
            || path.contains(['?', '#', '\\', ':', '%']);
        if odd {
            return Err(Error::failed("DSM announced an unusable API path"));
        }
        let mut url = self.0.clone();
        url.set_path(&format!("/webapi/{path}"));
        Ok(url)
    }
    /// The first resolved address that accepts a connection.
    pub fn reach(&self, timeout: Duration) -> std::io::Result<SocketAddr> {
        let addresses = self.0.socket_addrs(|| None)?;
        let end = Instant::now() + timeout;
        let mut last = std::io::Error::other("the name has no address");
        for address in addresses {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&address, left) {
                Ok(_) => return Ok(address),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.origin().ascii_serialization())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_spelling_per_address() {
        let shown = |s: &str| Origin::parse(s).unwrap().to_string();
        assert_eq!(
            shown("HTTPS://Nas.Example:5001/"),
            "https://nas.example:5001"
        );
        assert_eq!(shown("https://nas.example:443"), "https://nas.example");
        assert_eq!(
            shown(" http://[2001:DB8::1]:5000"),
            "http://[2001:db8::1]:5000"
        );
        let v6 = Origin::parse("https://[2001:db8::1]:5001").unwrap();
        assert_eq!(v6.host(), "2001:db8::1");
    }

    #[test]
    fn anything_but_a_bare_address_is_refused_without_repeating_it() {
        for bad in [
            "",
            "192.0.2.10:5001",
            "nas.example",
            "ftp://nas.example",
            "https://nas.example/webman",
            "https://nas.example/?a=1",
            "https://ops:hunter2@nas.example",
        ] {
            let e = Origin::parse(bad).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{bad}");
            assert!(!e.to_string().contains("hunter2"));
        }
    }

    #[test]
    fn api_paths_stay_below_webapi() {
        let o = Origin::parse("https://nas.example:5001").unwrap();
        assert_eq!(
            o.webapi("entry.cgi").unwrap().as_str(),
            "https://nas.example:5001/webapi/entry.cgi"
        );
        assert!(o.webapi("AudioStation/info.cgi").is_ok());
        for bad in [
            "",
            "/x",
            "../x",
            "a/../../x",
            "x?y",
            "http://evil",
            "%2e%2e/x",
        ] {
            assert!(o.webapi(bad).is_err(), "{bad}");
        }
    }
}
