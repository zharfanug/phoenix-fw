//! Finds attackers and keeps them out.
//!
//! CrowdSec reads the log of web sites and decides who is an attacker. This
//! module asks it for the decisions, and the ruleset drops those addresses. It
//! also stands between Traefik and the web application firewall of CrowdSec,
//! because the two speak different protocols.

use crate::{model::*, nft::expand, requests};
use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::Command,
    time::Duration,
};

/// Where CrowdSec tells its decisions, its web application firewall, and where
/// Traefik asks us about a request. Only this machine can reach them.
const DECISIONS: u16 = 8095;
const WAF: u16 = 7422;
pub const ASK: u16 = 7423;
/// Directory of files for CrowdSec, below the one for all services.
pub const DIR: &str = "crowdsec";
/// Where phoenixd keeps files of services.
pub const RUN: &str = "/run/phoenix";
/// Larger requests to a site with the web application firewall are refused.
pub const MAX_BODY: usize = 10 << 20;

pub fn needs_waf(c: &Config) -> bool {
    crate::proxy::is_on(c) && c.sites.iter().any(|s| s.waf && !s.disabled)
}

/// Whether CrowdSec has something to do.
pub fn is_on(c: &Config) -> bool {
    crate::proxy::is_on(c) && (c.protection.block_attackers || needs_waf(c))
}

/// Names and contents of the files for CrowdSec. YAML includes JSON.
pub fn files(c: &Config, rules: &str, dir: &Path) -> Vec<(&'static str, String)> {
    let state = "/var/lib/phoenix-crowdsec";
    let config = json!({
        "common": {"log_media": "stdout", "log_level": "info"},
        "config_paths": {
            "config_dir": format!("{rules}/config"),
            "data_dir": state,
            "hub_dir": format!("{rules}/config/hub"),
            "index_path": format!("{rules}/config/hub/.index.json"),
            "simulation_path": format!("{rules}/config/simulation.yaml"),
            "notification_dir": format!("{rules}/config/notifications"),
            "plugin_dir": format!("{rules}/config/plugins"),
        },
        "crowdsec_service": {"acquisition_path": dir.join("sources.yaml"), "parser_routines": 1},
        "db_config": {"type": "sqlite", "db_path": format!("{state}/crowdsec.db"), "use_wal": true, "flush": {"max_items": 5000, "max_age": "7d"}},
        "api": {
            "client": {"credentials_path": format!("{state}/credentials.yaml")},
            "server": {"listen_uri": format!("127.0.0.1:{DECISIONS}"), "profiles_path": dir.join("profiles.yaml"), "log_level": "warning"},
        },
        "prometheus": {"enabled": false},
    });
    let mut sources = json!({"filenames": [requests::FILE], "labels": {"type": "traefik"}}).to_string();
    if needs_waf(c) {
        let waf = json!({
            "source": "appsec",
            "listen_addr": format!("127.0.0.1:{WAF}"),
            "appsec_configs": ["crowdsecurity/appsec-default"],
            "labels": {"type": "appsec"},
        });
        sources = format!("{sources}\n---\n{waf}\n");
    }
    let profile = json!({
        "name": "default",
        "filters": ["Alert.Remediation == true && Alert.GetScope() == 'Ip'"],
        "decisions": [{"type": "ban", "duration": format!("{}h", c.protection.block_hours)}],
        "on_success": "break",
    });
    vec![("config.yaml", config.to_string()), ("sources.yaml", sources), ("profiles.yaml", profile.to_string())]
}

/// Addresses that are never dropped: those of the firewall, of its gateways,
/// and what the configuration lists.
pub fn spared(c: &Config) -> Vec<Range> {
    let one = |a: Ipv4Addr| Range { first: a, last: a };
    let own = c.interfaces.iter().flat_map(|i| [i.address, i.second_address]).flatten().map(|a| one(a.addr));
    let own = own.chain(c.tunnels.iter().map(|t| one(t.address.addr)));
    let ids = expand(&c.protection.never_block, &c.address_groups);
    let listed = c.addresses.iter().filter(|a| ids.contains(&a.id)).filter_map(|a| match a.value {
        AddressValue::Network(r) | AddressValue::Range(r) => Some(r),
        AddressValue::Mac(_) => None,
    });
    own.chain(c.routes.iter().map(|r| one(r.gateway))).chain(listed).collect()
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Decision {
    /// An address or a network.
    pub address: String,
    /// The rule that was broken, or what an administrator wrote.
    pub reason: String,
    pub manual: bool,
    /// Such as `3h59m53s`.
    pub remaining: String,
    /// False if the configuration spares this address.
    pub blocked: bool,
}

fn range(text: &str) -> Option<Range> {
    if text.contains('/') { Some(text.parse::<Cidr>().ok()?.range()) } else { text.parse().ok().map(|a| Range { first: a, last: a }) }
}

fn read_decisions(c: &Config, v: &Value) -> Vec<Decision> {
    let spared = spared(c);
    // The answer is null when there are none.
    let all = v.as_array().into_iter().flatten().filter(|d| d["type"] == "ban");
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut out: Vec<_> = all
        .filter_map(|d| {
            let r = range(d["value"].as_str()?)?;
            Some(Decision {
                address: text(&d["value"]),
                reason: text(&d["scenario"]),
                manual: d["origin"] == "cscli",
                remaining: text(&d["duration"]),
                blocked: !spared.iter().any(|s| s.overlaps(r)),
            })
        })
        .collect();
    out.sort_by(|a, b| a.address.cmp(&b.address));
    out.dedup_by(|a, b| a.address == b.address);
    out
}

/// What CrowdSec has decided so far.
pub fn decisions(c: &Config, key: &str) -> Result<Vec<Decision>, String> {
    let head = format!("GET /v1/decisions?type=ban HTTP/1.0\r\nHost: localhost\r\nX-Api-Key: {key}\r\nUser-Agent: phoenix/1\r\n\r\n");
    let (status, body) = ask(DECISIONS, head.as_bytes(), Duration::from_secs(2))?;
    if status != 200 {
        return Err(format!("CrowdSec answers {status}"));
    }
    Ok(read_decisions(c, &serde_json::from_slice(&body).map_err(|e| format!("CrowdSec: {e}"))?))
}

/// The addresses to drop.
pub fn blocked(all: &[Decision]) -> BTreeSet<Range> {
    all.iter().filter(|d| d.blocked).filter_map(|d| range(&d.address)).collect()
}

/// One request to a service of this machine. Returns the status and the body.
fn ask(port: u16, request: &[u8], limit: Duration) -> Result<(u16, Vec<u8>), String> {
    let run = || -> std::io::Result<Vec<u8>> {
        let mut s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), limit)?;
        s.set_read_timeout(Some(limit))?;
        s.set_write_timeout(Some(limit))?;
        s.write_all(request)?;
        let mut answer = Vec::new();
        s.take(64 << 20).read_to_end(&mut answer)?;
        Ok(answer)
    };
    let answer = run().map_err(|e| format!("CrowdSec: {e}"))?;
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or("CrowdSec: no answer")?;
    let status = std::str::from_utf8(&answer[..end]).ok().and_then(|h| h.split(' ').nth(1)?.parse().ok());
    Ok((status.ok_or("CrowdSec: no answer")?, answer[end + 4..].to_vec()))
}

/// What CrowdSec knows phoenixd by.
pub fn key(run: &Path) -> String {
    std::fs::read_to_string(run.join(DIR).join("key")).unwrap_or_default().trim().into()
}

fn cscli(run: &Path, args: &[&str]) -> Result<(), String> {
    let config = run.join(DIR).join("config.yaml");
    let out = Command::new("runuser")
        .args(["-u", "crowdsec", "--", "cscli", "-c"])
        .arg(config)
        .args(args)
        .output()
        .map_err(|e| format!("cscli: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

pub fn block(run: &Path, address: Cidr, hours: u32, reason: &str) -> Result<(), String> {
    let (kind, value) = if address.len == 32 { ("--ip", address.addr.to_string()) } else { ("--range", address.network().to_string()) };
    cscli(run, &["decisions", "add", kind, &value, "--duration", &format!("{hours}h"), &format!("--reason={reason}")])
}

pub fn unblock(run: &Path, address: Cidr) -> Result<(), String> {
    let (kind, value) = if address.len == 32 { ("--ip", address.addr.to_string()) } else { ("--range", address.network().to_string()) };
    cscli(run, &["decisions", "delete", kind, &value])
}

/// Turns the question of Traefik into one for CrowdSec. `None` if something is
/// missing that Traefik always sends.
fn question(key: &str, h: &HeaderMap, body: &[u8]) -> Option<Vec<u8>> {
    let get = |name: &str| h.get(name)?.to_str().ok();
    let (method, host, uri) = (get("x-forwarded-method")?, get("x-forwarded-host")?, get("x-forwarded-uri")?);
    let client: Ipv4Addr = get("x-forwarded-for")?.rsplit(',').next()?.trim().parse().ok()?;
    let mut out = format!(
        "{} / HTTP/1.0\r\nHost: localhost\r\nContent-Length: {}\r\nX-Crowdsec-Appsec-Api-Key: {key}\r\nX-Crowdsec-Appsec-Ip: {client}\r\n\
         X-Crowdsec-Appsec-Host: {host}\r\nX-Crowdsec-Appsec-Verb: {method}\r\nX-Crowdsec-Appsec-Uri: {uri}\r\n\
         X-Crowdsec-Appsec-User-Agent: {}\r\n",
        if body.is_empty() { "GET" } else { "POST" },
        body.len(),
        get("user-agent").unwrap_or_default(),
    )
    .into_bytes();
    // The rest is what the client sent.
    for (name, value) in h {
        let n = name.as_str();
        let ours = n.starts_with("x-crowdsec-") || n.starts_with("x-forwarded-");
        if !ours && !["host", "content-length", "connection", "transfer-encoding", "expect"].contains(&n) {
            out.extend([name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"].concat());
        }
    }
    out.extend(b"\r\n");
    out.extend(body);
    Some(out)
}

/// Answers Traefik whether a request may pass. Without an answer from CrowdSec
/// it may not.
pub fn router() -> Router {
    let handler = move |h: HeaderMap, body: Bytes| async move {
        let Some(q) = question(&key(RUN.as_ref()), &h, &body) else { return (StatusCode::BAD_REQUEST, "") };
        let answer = tokio::task::spawn_blocking(move || ask(WAF, &q, Duration::from_secs(5))).await;
        match answer {
            Ok(Ok((200, _))) => (StatusCode::OK, ""),
            Ok(Ok((403, _))) => (StatusCode::FORBIDDEN, "This request was blocked.\n"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "Please try again in a moment.\n"),
        }
    };
    Router::new().fallback(handler).layer(DefaultBodyLimit::max(MAX_BODY))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_dropped() {
        let c: Config = serde_json::from_value(json!({
            "hostname": "fw",
            "interfaces": [{"name": "eth2", "mode": "static", "address": "198.51.100.1/24"}],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}],
            "addresses": [{"id": "office", "name": "Office", "type": "network", "value": "203.0.113.0/24"}],
            "protection": {"never_block": ["office"]}
        }))
        .unwrap();
        let d = |value: &str, kind: &str| json!({"value": value, "type": kind, "scenario": "crowdsecurity/http-probing", "origin": "crowdsec", "duration": "3h"});
        let all = json!([
            d("198.51.100.7", "ban"),
            d("198.51.100.7", "ban"),
            d("198.51.100.254", "ban"),
            d("203.0.113.9", "ban"),
            d("203.0.112.0/22", "ban"),
            d("192.0.2.0/24", "ban"),
            d("192.0.2.1", "captcha"),
            d("2001:db8::1", "ban")
        ]);
        let all = read_decisions(&c, &all);
        assert_eq!(all.len(), 5);
        let drop: Vec<_> = blocked(&all).iter().map(ToString::to_string).collect();
        assert_eq!(drop, ["192.0.2.0-192.0.2.255", "198.51.100.7-198.51.100.7"]);
        assert_eq!(read_decisions(&c, &Value::Null), []);
    }

    #[test]
    fn questions() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("x-forwarded-method", "POST"),
            ("x-forwarded-host", "www.example.com"),
            ("x-forwarded-uri", "/a?b=1"),
            ("x-forwarded-for", "192.0.2.9, 198.51.100.7"),
            ("x-crowdsec-appsec-ip", "10.0.0.1"),
            ("content-type", "text/plain"),
            ("content-length", "9"),
        ] {
            h.insert(k, v.parse().unwrap());
        }
        let q = String::from_utf8(question("k", &h, b"hi").unwrap()).unwrap().to_lowercase();
        assert!(q.starts_with("post / http/1.0\r\n") && q.ends_with("\r\n\r\nhi"), "{q}");
        assert!(q.contains("appsec-ip: 198.51.100.7\r\n") && !q.contains("10.0.0.1") && q.contains("content-type: text/plain\r\n"));
        assert_eq!(q.matches("content-length").count(), 1);
        h.remove("x-forwarded-for");
        assert!(question("k", &h, b"").is_none());
    }
}
