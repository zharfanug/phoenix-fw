//! Encrypted connections to other servers. Certificates are always checked.

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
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
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(crypto).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    Ok(Arc::new(config.with_root_certificates(roots).with_no_client_auth()))
}
