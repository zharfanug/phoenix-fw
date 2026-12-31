//! Encrypted connections to other servers. Certificates are always checked.

use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_name,
    },
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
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

/// Names a key pair by its public half: SHA-256 in hexadecimal.
fn key_id(public: &[u8]) -> String {
    Sha256::digest(public).iter().map(|b| format!("{b:02x}")).collect()
}

/// Which private key the first certificate in `pem` needs.
pub fn certificate_key_id(pem: &str) -> Result<String, String> {
    let c = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| "there is no certificate in PEM form")?;
    let c = ParsedCertificate::try_from(&c).map_err(|e| e.to_string())?;
    Ok(key_id(&c.subject_public_key_info()))
}

/// Whether the first certificate in `pem` is for this host.
pub fn is_for(pem: &str, host: &str) -> bool {
    let Ok(c) = CertificateDer::from_pem_slice(pem.as_bytes()) else { return false };
    let (Ok(c), Ok(name)) = (ParsedCertificate::try_from(&c), ServerName::try_from(host)) else { return false };
    verify_server_name(&c, &name).is_ok()
}

/// When the first certificate in `pem` ends, in seconds since 1970.
pub fn ends(pem: &str) -> Option<u64> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
    // Certificate, and in it: version, number, algorithm, issuer, validity.
    let (_, certificate, _) = der_item(&der)?;
    let (_, mut rest, _) = der_item(certificate)?;
    if rest.first() == Some(&0xa0) {
        rest = der_item(rest)?.2;
    }
    for _ in 0..3 {
        rest = der_item(rest)?.2;
    }
    let (_, validity, _) = der_item(rest)?;
    let (kind, text, _) = der_item(der_item(validity)?.2)?;
    let text = std::str::from_utf8(text).ok()?;
    // Years have two digits in one of the two formats.
    let text = match kind {
        0x17 if text.get(..2)? < "50" => format!("20{text}"),
        0x17 => format!("19{text}"),
        _ => text.to_string(),
    };
    let n = |at: usize, len: usize| text.get(at..at + len)?.parse::<u64>().ok();
    let (year, month, day) = (n(0, 4)?, n(4, 2)?, n(6, 2)?);
    let days = days(year, month, day)?;
    Some(((days * 24 + n(8, 2)?) * 60 + n(10, 2)?) * 60 + n(12, 2)?)
}

/// From 1970 to this day.
pub fn days(year: u64, month: u64, day: u64) -> Option<u64> {
    // Counting from March puts the leap day at the end of the year.
    let (y, m) = if month > 2 { (year, month - 3) } else { (year.checked_sub(1)?, month + 9) };
    (y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + day).checked_sub(719_469)
}

/// Splits off the first item: its kind, its content, and what follows.
fn der_item(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&kind, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x83 => {
            let (len, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            (len.iter().fold(0, |n, b| n << 8 | usize::from(*b)), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    Some((kind, content, rest))
}

/// Finds the private key in a PEM file. Returns its id, and only this part.
pub fn read_key(pem: &str) -> Result<(String, String), String> {
    let none = || "there is no private key in PEM form, or it has a password".to_string();
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| none())?;
    let key = provider().key_provider.load_private_key(key).map_err(|e| e.to_string())?;
    let id = key_id(&key.public_key().ok_or("this kind of key is not supported")?);
    const END: &str = "PRIVATE KEY-----";
    let first = pem.find(END).ok_or_else(none)?;
    let start = pem[..first].rfind("-----BEGIN").ok_or_else(none)?;
    let end = first + END.len();
    let end = end + pem[end..].find(END).ok_or_else(none)? + END.len();
    Ok((id, format!("{}\n", &pem[start..end])))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_of_certificates() {
        for (year, month, day, want) in [(2026, 12, 31, 1_798_675_200), (2028, 2, 29, 1_835_395_200), (2055, 3, 1, 2_687_472_000_u64)] {
            let mut p = rcgen::CertificateParams::new(vec!["a.example.com".into()]).unwrap();
            p.not_after = rcgen::date_time_ymd(year, month, day);
            let key = rcgen::KeyPair::generate().unwrap();
            assert_eq!(ends(&p.self_signed(&key).unwrap().pem()), Some(want), "{year}");
        }
        assert_eq!(ends("x"), None);
    }
}
