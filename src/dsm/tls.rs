//! Trust on first use: a certificate is learned once and afterwards only that one is accepted.
use super::origin::Origin;
use crate::error::{Error, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct};
use rustls::{Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// SHA-256 of the certificate the way DSM and browsers show it: `AB:CD:...`.
pub fn fingerprint(certificate: &[u8]) -> String {
    let hex: Vec<String> = Sha256::digest(certificate)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    hex.join(":")
}

/// Checks the certificate against a pin instead of a CA. The handshake signature is still
/// verified: without it anybody could present a copy of the NAS's public certificate.
#[derive(Debug)]
pub struct PinVerifier {
    /// `None` only while learning, on a connection that never carries a request.
    expected: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    fn new(expected: Option<String>) -> Arc<Self> {
        Arc::new(PinVerifier {
            expected,
            seen: Mutex::new(None),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        })
    }
    fn seen(&self) -> Option<String> {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.clone()
    }
    /// `CertificateChanged` when the last handshake showed another certificate than expected.
    pub fn changed(&self, origin: &Origin) -> Option<Error> {
        let (expected, actual) = (self.expected.clone()?, self.seen()?);
        (expected != actual).then(|| Error::CertificateChanged {
            origin: origin.to_string(),
            expected,
            actual,
        })
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = fingerprint(end_entity);
        let fits = self.expected.as_ref().is_none_or(|e| *e == actual);
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(actual);
        if fits {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, known)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, known)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let known = &self.provider.signature_verification_algorithms;
        known.supported_schemes()
    }
}

fn client_config(verifier: Arc<PinVerifier>) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(verifier.provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::failed(format!("cannot set up TLS: {e}")))?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// A TLS configuration that accepts only the certificate with this fingerprint.
pub fn pinned(expected: String) -> Result<(ClientConfig, Arc<PinVerifier>)> {
    let verifier = PinVerifier::new(Some(expected));
    Ok((client_config(verifier.clone())?, verifier))
}

/// Completes one handshake, sends nothing else and returns the certificate's fingerprint.
pub fn learn(origin: &Origin, address: SocketAddr, timeout: Duration) -> Result<String> {
    let failed = |what: String| {
        Error::Unreachable(format!("no TLS connection to {origin} is possible: {what}"))
    };
    let verifier = PinVerifier::new(None);
    let name = ServerName::try_from(origin.host().to_string())
        .map_err(|_| Error::Usage(format!("{origin} has an unusable host name")))?;
    let mut tls = ClientConnection::new(Arc::new(client_config(verifier.clone())?), name)
        .map_err(|e| failed(e.to_string()))?;
    let mut tcp =
        TcpStream::connect_timeout(&address, timeout).map_err(|e| failed(e.to_string()))?;
    tcp.set_read_timeout(Some(timeout))?;
    tcp.set_write_timeout(Some(timeout))?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp)
            .map_err(|e| failed(e.to_string()))?;
    }
    tls.send_close_notify();
    let _ = tls.write_tls(&mut tcp);
    verifier
        .seen()
        .ok_or_else(|| failed("the server sent no certificate".into()))
}
