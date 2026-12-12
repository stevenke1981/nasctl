//! Address choice, certificate pinning and what a request looks like.
mod access_server;

use access_server::dsm::{Creds, Dsm, PASSWORD, SharedDsm, error, handler, ok};
use access_server::{Identity, Reply, Server};
use nasctl::config::Config;
use nasctl::dsm::http::HttpDsm;
use nasctl::dsm::state::StateDir;
use nasctl::dsm::{Call, Dsm as _};
use nasctl::error::Error;
use serde_json::json;
use std::path::Path;

fn client(origins: &[&str], state: &Path, creds: Creds) -> HttpDsm {
    let mut config = Config::default();
    config.nas.origins = origins.iter().map(|o| o.to_string()).collect();
    HttpDsm::with(&config, Box::new(creds), Some(StateDir::new(state)))
}

fn info() -> Call {
    Call::read("SYNO.Core.System", "info").version(1)
}

fn echo() -> SharedDsm {
    Dsm::new(|_| Some(ok(json!("fine"))))
}

#[test]
fn the_first_certificate_is_stored_and_another_one_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (Identity::new(), Identity::new());
    let dsm = echo();
    let server = Server::https(&first, handler(&dsm));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    assert_eq!(nas.call(&info()).unwrap(), json!("fine"));
    nas.sign_in(true).unwrap();
    drop(nas);
    let state = StateDir::new(dir.path());
    let pin = state.pins().unwrap()[&server.origin].clone();
    assert_eq!(pin.sha256, first.fingerprint);

    // The same certificate again is fine, also from the stored session.
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    nas.call(&info()).unwrap();
    let before = server.requests().len();

    server.become_(&second);
    let changed = client(&[&server.origin], dir.path(), Creds::right());
    for _ in 0..2 {
        match changed.call(&info()).unwrap_err() {
            Error::CertificateChanged {
                expected, actual, ..
            } => {
                assert_eq!(expected, first.fingerprint);
                assert_eq!(actual, second.fingerprint);
            }
            e => panic!("{e}"),
        }
    }
    assert_eq!(server.requests().len(), before, "a request was sent");
    let pin = state.pins().unwrap()[&server.origin].clone();
    assert_eq!(pin.sha256, first.fingerprint, "the pin was replaced");

    // A download opens its own connection, so it meets the new certificate while signed in.
    let mut out = Vec::new();
    let e = nas.download(&info(), &mut out).unwrap_err();
    assert_eq!(e.exit_code(), 7, "{e}");
    assert_eq!(server.requests().len(), before, "a session id was sent");
}

#[test]
fn a_copied_certificate_without_its_key_is_refused() {
    for tls12 in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let real = Identity::new();
        let fake = Identity::impostor(&real);
        let start = if tls12 { Server::tls12 } else { Server::https };
        let server = start(&fake, handler(&echo()));
        let nas = client(&[&server.origin], dir.path(), Creds::right());
        assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 6);
        let state = StateDir::new(dir.path());
        assert!(state.pins().unwrap().is_empty(), "learned from an impostor");

        state
            .add_pin(&server.origin, real.fingerprint.clone())
            .unwrap();
        assert_eq!(nas.call(&info()).unwrap_err().exit_code(), 6);
        assert!(server.requests().is_empty());
    }
}

#[test]
fn tls_1_2_works() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::tls12(&Identity::new(), handler(&echo()));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    assert_eq!(nas.call(&info()).unwrap(), json!("fine"));
}

#[test]
fn with_verify_a_self_signed_certificate_is_refused_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::https(&Identity::new(), handler(&echo()));
    let mut config = Config::default();
    config.nas.origins = vec![server.origin.clone()];
    config.tls.verify = true;
    let state = StateDir::new(dir.path());
    let nas = HttpDsm::with(&config, Box::new(Creds::right()), Some(state));
    let e = nas.call(&info()).unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert!(server.requests().is_empty());
}

#[test]
fn addresses_are_tried_in_order() {
    let dir = tempfile::tempdir().unwrap();
    // Bound and closed again: nothing listens there.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("https://{}", closed.local_addr().unwrap());
    drop(closed);
    let server = Server::http(handler(&echo()));
    let nas = client(&[&dead, &server.origin], dir.path(), Creds::right());
    assert_eq!(nas.session().unwrap().origin, server.origin);

    let nas = client(&[&dead], dir.path(), Creds::right());
    let e = nas.call(&info()).unwrap_err();
    assert_eq!(e.exit_code(), 6);
    assert!(e.to_string().contains(&dead), "{e}");
    assert_eq!(
        client(&[], dir.path(), Creds::right())
            .session()
            .unwrap_err()
            .exit_code(),
        3
    );
}

#[test]
fn a_redirect_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let target = Server::http(handler(&echo()));
    let location = format!("{}/webapi/query.cgi?secret=1", target.origin);
    let server = Server::http(Box::new(move |_| Reply::Raw {
        status: 302,
        headers: vec![("Location", location.clone())],
        body: vec![],
    }));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    let e = nas.call(&info()).unwrap_err().to_string();
    assert!(e.contains(&target.origin) && !e.contains("secret"), "{e}");
    assert_eq!(target.connections(), 0);
    assert_eq!(server.count("Auth"), 0);
}

#[test]
fn values_are_encoded_for_the_request_format_and_secrets_stay_out_of_urls() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::http(handler(&echo()));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    let call = info()
        .arg("text", "a&b")
        .arg("list", json!(["x", 1]))
        .arg("on", true);
    nas.call(&call).unwrap();
    nas.download(
        &Call::read("SYNO.FileStation.Download", "download"),
        &mut Vec::new(),
    )
    .unwrap();
    let body = std::io::Cursor::new(b"x".to_vec());
    let upload = Call::write("SYNO.FileStation.Upload", "upload");
    nas.upload(&upload, "a.txt", 1, Box::new(body)).unwrap();
    drop(nas);
    let requests = server.requests();
    let sent = requests
        .iter()
        .find(|r| r.call() == "SYNO.Core.System info v1");
    let sent = sent.unwrap();
    assert_eq!(sent.param("text"), Some("\"a&b\""));
    assert_eq!(sent.param("list"), Some("[\"x\",1]"));
    assert_eq!(sent.param("on"), Some("true"));
    for r in &requests {
        for (key, value) in &r.query {
            assert!(key != "_sid" && !value.contains(PASSWORD), "{}", r.call());
            assert!(
                key == "SynoToken" || !value.contains("-secret"),
                "{}",
                r.call()
            );
        }
        // `Referer` would carry the SynoToken of the URL.
        assert!(r.header("referer").is_none());
    }
}

#[test]
fn upload_fields_come_before_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::http(handler(&echo()));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    let call = Call::write("SYNO.FileStation.Upload", "upload")
        .version(2)
        .arg("path", "/docker")
        .arg("overwrite", true);
    let body = std::io::Cursor::new(b"hello".to_vec());
    nas.upload(&call, "硬碟.txt", 5, Box::new(body)).unwrap();
    let requests = server.requests();
    let sent = requests.iter().find(|r| r.file.is_some()).unwrap();
    // The server drops what follows the file, so everything listed here came first.
    assert_eq!(sent.call(), "SYNO.FileStation.Upload upload v2");
    assert_eq!(sent.param("path"), Some("/docker"));
    assert_eq!(sent.param("overwrite"), Some("true"));
    assert!(sent.param("_sid").is_some());
    assert_eq!(sent.file, Some(("硬碟.txt".into(), b"hello".to_vec())));
    assert!(sent.header("content-length").is_some());

    let body = Box::new(std::io::empty());
    let e = nas.upload(&call, "a\r\nb", 0, body).unwrap_err();
    assert_eq!(e.exit_code(), 2);
    // Less data than announced must not look like a complete file.
    let short = Box::new(std::io::Cursor::new(b"abc".to_vec()));
    assert!(nas.upload(&call, "short", 10, short).is_err());
}

#[test]
fn downloads() {
    let dir = tempfile::tempdir().unwrap();
    let report = br#"{"success":false,"error":{"code":408}}"#;
    let dsm = Dsm::new(move |r| {
        assert_eq!(r.method, "GET");
        let file = |body: &[u8]| Reply::Raw {
            status: 200,
            headers: vec![("Content-Disposition", "attachment; filename=\"a\"".into())],
            body: body.to_vec(),
        };
        Some(match r.param("path").unwrap() {
            "missing" => error(408),
            "gone" => Reply::Raw {
                status: 404,
                headers: vec![],
                body: b"<html>".to_vec(),
            },
            "cut" => Reply::Truncated(b"half".to_vec()),
            "report" => file(report),
            _ => file(&[7; 200_000]),
        })
    });
    let server = Server::https(&Identity::new(), handler(&dsm));
    let nas = client(&[&server.origin], dir.path(), Creds::right());
    let get = |path: &str| {
        let call = Call::read("SYNO.FileStation.Download", "download")
            .version(2)
            .arg("path", path);
        let mut out = Vec::new();
        (nas.download(&call, &mut out), out)
    };
    let (n, out) = get("big");
    assert_eq!((n.unwrap(), out.len()), (200_000, 200_000));
    let (e, out) = get("missing");
    assert!(matches!(e, Err(Error::Dsm { code: 408, .. })), "{e:?}");
    assert!(out.is_empty());
    assert!(get("gone").0.unwrap_err().to_string().contains("404"));
    assert_eq!(get("cut").0.unwrap_err().exit_code(), 6);
    assert_eq!(get("report").1, report, "a file that looks like an error");
}
