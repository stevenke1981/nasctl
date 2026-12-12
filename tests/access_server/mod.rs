//! A small imitation of DSM's web server on 127.0.0.1 for the `access_*` tests.
#![allow(dead_code)]

pub mod dsm;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// Without the query.
    pub path: String,
    /// As sent, undecoded.
    pub raw_query: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    /// Decoded form fields, or multipart parts in the order they were sent.
    pub fields: Vec<(String, String)>,
    /// Name and content of a multipart file.
    pub file: Option<(String, Vec<u8>)>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        find(&self.headers, name)
    }
    /// A parameter from the body or, for GET, from the query.
    pub fn param(&self, name: &str) -> Option<&str> {
        find(&self.fields, name).or_else(|| find(&self.query, name))
    }
    pub fn call(&self) -> String {
        let get = |name| self.param(name).unwrap_or("-");
        format!("{} {} v{}", get("api"), get("method"), get("version"))
    }
}

fn find<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub enum Reply {
    Json(serde_json::Value),
    Raw {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    /// Close the connection without an answer.
    Hangup,
    /// Promise more than is sent, then close.
    Truncated(Vec<u8>),
}

pub type Handler = Box<dyn FnMut(&Request) -> Reply + Send>;

#[derive(Clone)]
pub struct Identity {
    key: Arc<CertifiedKey>,
    pub fingerprint: String,
}

impl Identity {
    pub fn new() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["nas.example".into()]).unwrap();
        Self::from_parts(made.cert.der().clone(), made.signing_key.serialize_der())
    }
    /// The public certificate of `other` with a key that does not belong to it.
    pub fn impostor(other: &Identity) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        Self::from_parts(other.key.cert[0].clone(), key.serialize_der())
    }
    fn from_parts(cert: CertificateDer<'static>, key: Vec<u8>) -> Self {
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key));
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        Identity {
            fingerprint: nasctl::dsm::tls::fingerprint(&cert),
            key: Arc::new(CertifiedKey::new(vec![cert], key)),
        }
    }
}

#[derive(Debug)]
struct Always(Arc<CertifiedKey>);
impl ResolvesServerCert for Always {
    fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

struct Shared {
    tls: Mutex<Option<Arc<ServerConfig>>>,
    handler: Mutex<Handler>,
    requests: Mutex<Vec<Request>>,
    connections: AtomicUsize,
}

pub struct Server {
    pub origin: String,
    shared: Arc<Shared>,
}

fn tls_config(id: &Identity, versions: &[&'static SupportedProtocolVersion]) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Always(id.key.clone())));
    Arc::new(config)
}

impl Server {
    pub fn https(id: &Identity, handler: Handler) -> Self {
        Self::start(Some(tls_config(id, rustls::ALL_VERSIONS)), handler)
    }
    pub fn http(handler: Handler) -> Self {
        Self::start(None, handler)
    }
    pub fn tls12(id: &Identity, handler: Handler) -> Self {
        let config = tls_config(id, &[&rustls::version::TLS12]);
        Self::start(Some(config), handler)
    }
    fn start(tls: Option<Arc<ServerConfig>>, handler: Handler) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let origin = format!("{scheme}://{}", listener.local_addr().unwrap());
        let shared = Arc::new(Shared {
            tls: Mutex::new(tls),
            handler: Mutex::new(handler),
            requests: Mutex::default(),
            connections: AtomicUsize::new(0),
        });
        let for_thread = shared.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = for_thread.clone();
                std::thread::spawn(move || shared.connection(stream));
            }
        });
        Server { origin, shared }
    }
    /// Later connections get another certificate.
    pub fn become_(&self, id: &Identity) {
        *self.shared.tls.lock().unwrap() = Some(tls_config(id, rustls::ALL_VERSIONS));
    }
    pub fn requests(&self) -> Vec<Request> {
        self.shared.requests.lock().unwrap().clone()
    }
    /// `API method vN` of every request so far.
    pub fn calls(&self) -> Vec<String> {
        self.requests().iter().map(Request::call).collect()
    }
    /// Requests whose `API method vN` contains `part`.
    pub fn count(&self, part: &str) -> usize {
        self.calls().iter().filter(|c| c.contains(part)).count()
    }
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }
}

impl Shared {
    fn connection(&self, stream: TcpStream) {
        self.connections.fetch_add(1, Ordering::SeqCst);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
        let tls = self.tls.lock().unwrap().clone();
        match tls {
            None => self.serve(stream),
            Some(config) => {
                let Ok(tls) = ServerConnection::new(config) else {
                    return;
                };
                self.serve(StreamOwned::new(tls, stream));
            }
        }
    }
    fn serve(&self, stream: impl Read + Write) {
        let mut stream = BufReader::new(stream);
        while let Some(request) = read_request(&mut stream) {
            self.requests.lock().unwrap().push(request.clone());
            let reply = (self.handler.lock().unwrap())(&request);
            let out = stream.get_mut();
            let sent = match reply {
                Reply::Json(v) => {
                    let body = v.to_string().into_bytes();
                    let json = "application/json; charset=\"UTF-8\"".to_string();
                    answer(out, 200, &[("Content-Type", json)], body.len(), &body)
                }
                Reply::Raw {
                    status,
                    headers,
                    body,
                } => answer(out, status, &headers, body.len(), &body),
                Reply::Hangup => return,
                Reply::Truncated(body) => {
                    let _ = answer(out, 200, &[], body.len() + 100, &body);
                    return;
                }
            };
            if sent.is_err() {
                return;
            }
        }
    }
}

fn answer(
    out: &mut impl Write,
    status: u16,
    headers: &[(&'static str, String)],
    length: usize,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n");
    for (name, value) in headers {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    out.write_all(head.as_bytes())?;
    out.write_all(body)?;
    out.flush()
}

fn read_request(stream: &mut impl BufRead) -> Option<Request> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).ok()? == 0 {
            return None;
        }
        match line.trim_end() {
            "" => break,
            l => lines.push(l.to_string()),
        }
    }
    let mut first = lines.first()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?.to_string());
    let (path, raw_query) = target.split_once('?').unwrap_or((&target, ""));
    let headers: Vec<(String, String)> = lines[1..]
        .iter()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    let length = find(&headers, "content-length").map_or(0, |l| l.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    let kind = find(&headers, "content-type")
        .unwrap_or_default()
        .to_string();
    let (fields, file) = match kind.split_once("boundary=") {
        Some((_, boundary)) => multipart(&body, boundary),
        None => (pairs(std::str::from_utf8(&body).unwrap()), None),
    };
    Some(Request {
        method,
        path: path.to_string(),
        raw_query: raw_query.to_string(),
        query: pairs(raw_query),
        headers,
        fields,
        file,
    })
}

fn pairs(text: &str) -> Vec<(String, String)> {
    let decode = |s: &str| {
        let s = s.replace('+', " ");
        let mut out = Vec::new();
        let mut rest = s.as_bytes();
        while let Some((&b, tail)) = rest.split_first() {
            if b == b'%' {
                let hex = std::str::from_utf8(&tail[..2]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                rest = &tail[2..];
            } else {
                out.push(b);
                rest = tail;
            }
        }
        String::from_utf8(out).unwrap()
    };
    text.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

type Parts = (Vec<(String, String)>, Option<(String, Vec<u8>)>);

/// The bodies of the tests are ASCII apart from the file name, so text is enough here. Fields
/// after the file are dropped, as DSM does.
fn multipart(body: &[u8], boundary: &str) -> Parts {
    let text = String::from_utf8_lossy(body);
    let mut fields = Vec::new();
    for part in text.split(&format!("--{boundary}")).skip(1) {
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let value = value.strip_suffix("\r\n").unwrap_or(value);
        let quoted = |key: &str| {
            let rest = head.split_once(&format!("{key}=\""))?.1;
            Some(rest.split_once('"')?.0.to_string())
        };
        if let Some(name) = quoted("; filename") {
            return (fields, Some((name, value.as_bytes().to_vec())));
        }
        fields.push((quoted("; name").unwrap(), value.to_string()));
    }
    (fields, None)
}
