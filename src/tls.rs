//! Encrypted connections to other servers. Certificates are always checked.

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Public certificate authorities, for servers without their own.
const PUBLIC_CAS: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Reads certificates in PEM form.
pub fn read_ca(pem: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    if roots.is_empty() { Err("there is no certificate in PEM form".into()) } else { Ok(roots) }
}

/// Trusts the certificates in `ca`, or the public ones when it is empty.
pub fn client(ca: &str) -> Result<Arc<ClientConfig>, String> {
    let roots = if ca.is_empty() {
        read_ca(&std::fs::read_to_string(PUBLIC_CAS).map_err(|e| format!("{PUBLIC_CAS}: {e}"))?)?
    } else {
        read_ca(ca)?
    };
    let config = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    Ok(Arc::new(config.with_root_certificates(roots).with_no_client_auth()))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// SHA-256 of the first certificate in `pem`.
pub fn fingerprint(pem: &str) -> Result<Vec<u8>, String> {
    let c = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| e.to_string())?;
    Ok(Sha256::digest(&c).to_vec())
}

/// Trusts exactly one certificate, whatever is in it. `fingerprint` may be only
/// the first bytes, but not less than 128 bits.
pub fn pinned(fingerprint: &[u8]) -> Result<Arc<ClientConfig>, String> {
    if fingerprint.len() < 16 {
        return Err("the fingerprint is too short".into());
    }
    let verifier = Arc::new(Pinned { fingerprint: fingerprint.into(), provider: provider() });
    let config = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    Ok(Arc::new(config.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth()))
}

#[derive(Debug)]
struct Pinned {
    fingerprint: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if Sha256::digest(cert).starts_with(&self.fingerprint) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }
    // The server must still prove that it has the key.
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, s: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(m, c, s, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, s: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(m, c, s, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
