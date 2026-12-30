//! Administrators from an LDAP directory, such as FreeIPA or Active Directory.
//!
//! The firewall logs in with its own account, finds the user, and then tries
//! the user's password. Connections are always encrypted and the certificate
//! is always checked.

use crate::model::{Dn, Ldap, LdapGroup, LdapTls};
use ldap3::{LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry, SearchOptions, ldap_escape};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{sync::Arc, time::Duration};

/// Public certificate authorities, for servers without `ca`.
const PUBLIC_CAS: &str = "/etc/ssl/certs/ca-certificates.crt";
/// For each server, from connecting to the last answer.
const PATIENCE: Duration = Duration::from_secs(5);
const WRONG_PASSWORD: u32 = 49;

#[derive(Debug, PartialEq)]
pub struct Found {
    pub dn: String,
    pub groups: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum Error {
    /// No such user, or a wrong password.
    WrongLogin,
    /// The question could not be answered.
    Failed(String),
}

impl From<LdapError> for Error {
    fn from(e: LdapError) -> Self {
        Error::Failed(e.to_string())
    }
}

/// Reads certificates in PEM form.
pub fn read_ca(pem: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    if roots.is_empty() { Err("there is no certificate in PEM form".into()) } else { Ok(roots) }
}

fn tls(c: &Ldap) -> Result<Arc<ClientConfig>, String> {
    let roots = if c.ca.is_empty() {
        read_ca(&std::fs::read_to_string(PUBLIC_CAS).map_err(|e| format!("{PUBLIC_CAS}: {e}"))?)?
    } else {
        read_ca(&c.ca)?
    };
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(crypto).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    Ok(Arc::new(config.with_root_certificates(roots).with_no_client_auth()))
}

/// Finds a user, and checks the password if there is one. The servers are
/// tried in order until one answers.
pub async fn find(c: &Ldap, secret: &str, user: &str, password: Option<&str>) -> Result<Found, Error> {
    // A login without a password succeeds in LDAP, as nobody.
    if user.is_empty() || password.is_some_and(str::is_empty) {
        return Err(Error::WrongLogin);
    }
    let tls = tls(c).map_err(Error::Failed)?;
    let mut problems = Vec::new();
    for server in &c.servers {
        let (scheme, port) = match c.tls {
            LdapTls::Ldaps => ("ldaps", 636),
            LdapTls::Starttls => ("ldap", 389),
        };
        let url = format!("{scheme}://{}:{}", server.host, server.port.unwrap_or(port));
        let settings = LdapConnSettings::new().set_config(tls.clone()).set_starttls(c.tls == LdapTls::Starttls);
        match tokio::time::timeout(PATIENCE, ask(c, settings, &url, secret, user, password)).await {
            Ok(Err(Error::Failed(e))) => problems.push(format!("{url}: {e}")),
            Ok(answer) => return answer,
            Err(_) => problems.push(format!("{url}: no answer in time")),
        }
    }
    Err(Error::Failed(problems.join("; ")))
}

async fn ask(c: &Ldap, settings: LdapConnSettings, url: &str, secret: &str, user: &str, password: Option<&str>) -> Result<Found, Error> {
    let missing = || Error::Failed("the directory settings are incomplete".into());
    let (bind_dn, base_dn) = (c.bind_dn.as_ref().ok_or_else(missing)?.to_string(), c.base_dn.as_ref().ok_or_else(missing)?.to_string());
    if secret.is_empty() {
        return Err(Error::Failed("the password of the bind account is not set".into()));
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, url).await?;
    // Ends when `ldap` is dropped.
    tokio::spawn(conn.drive());

    let bound = ldap.simple_bind(&bind_dn, secret).await?;
    if bound.rc != 0 {
        return Err(Error::Failed(format!("the bind account was refused: {bound}")));
    }
    let filter = format!("({}={})", c.user_attribute, ldap_escape(user));
    ldap.with_search_options(SearchOptions::new().sizelimit(2));
    let (entries, _) = ldap.search(&base_dn, Scope::Subtree, &filter, ["memberOf"]).await?.success()?;
    let mut entries = entries.into_iter().map(SearchEntry::construct);
    let entry = entries.next().ok_or(Error::WrongLogin)?;
    if entries.next().is_some() {
        return Err(Error::Failed(format!("several users match {filter}")));
    }
    if entry.dn.is_empty() {
        return Err(Error::Failed("the user has no name in the directory".into()));
    }
    if let Some(p) = password {
        let bound = ldap.simple_bind(&entry.dn, p).await?;
        match bound.rc {
            0 => {}
            WRONG_PASSWORD => return Err(Error::WrongLogin),
            _ => return Err(Error::Failed(format!("the login was refused: {bound}"))),
        }
    }
    let _ = ldap.unbind().await;
    let groups = entry.attrs.into_iter().filter(|(k, _)| k.eq_ignore_ascii_case("memberOf")).flat_map(|(_, v)| v).collect();
    Ok(Found { dn: entry.dn, groups })
}

/// The role of the first line that names one of these groups.
pub fn role(groups: &[String], lines: &[LdapGroup]) -> Option<String> {
    let mine: Vec<Dn> = groups.iter().filter_map(|g| g.parse().ok()).collect();
    lines.iter().find(|l| mine.iter().any(|g| g.same(&l.group))).map(|l| l.role.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_matching_group_decides() {
        let lines: Vec<LdapGroup> = serde_json::from_value(serde_json::json!([
            {"group": "cn=Net Admins,cn=groups,dc=example,dc=com", "role": "superuser"},
            {"group": "cn=staff,cn=groups,dc=example,dc=com", "role": "readonly"},
        ]))
        .unwrap();
        let of = |g: &[&str]| role(&g.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &lines);
        assert_eq!(of(&["cn=staff,cn=groups,dc=example,dc=com", "CN=net admins, CN=groups, DC=example, DC=com"]).unwrap(), "superuser");
        assert_eq!(of(&["cn=staff,cn=groups,dc=example,dc=com"]).unwrap(), "readonly");
        assert_eq!(of(&["cn=staff,dc=example,dc=com", "junk"]), None);
        assert_eq!(of(&[]), None);
    }
}
