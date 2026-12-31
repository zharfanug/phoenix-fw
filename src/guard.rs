//! Finds attackers and keeps them out.
//!
//! phoenixd has one list of blocked addresses, and the ruleset drops their
//! packets. They come from CrowdSec, which reads the log of web sites, from
//! the ruleset, which notices port scans, from failed logins to the firewall
//! itself, and from administrators. The active firewall of a pair sends the
//! list to the other one.
//!
//! This module also stands between Traefik and the web application firewall of
//! CrowdSec, because the two speak different protocols.

use crate::{accounts::Accounts, model::*, nft::expand, requests, store::now, system};
use axum::{
    Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::Command,
    sync::{Mutex, MutexGuard, PoisonError},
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

/// Addresses that are never dropped: those of the firewall, of its gateways, of
/// networks for management, and what the configuration lists.
pub fn spared(c: &Config) -> Vec<Range> {
    let one = |a: Ipv4Addr| Range { first: a, last: a };
    let own = c.interfaces.iter().flat_map(|i| [i.address, i.second_address]).flatten().map(|a| one(a.addr));
    let own = own.chain(c.tunnels.iter().map(|t| one(t.address.addr)));
    let ids = expand(&c.protection.never_block, &c.address_groups);
    let listed = c.addresses.iter().filter(|a| ids.contains(&a.id)).filter_map(|a| match a.value {
        AddressValue::Network(r) | AddressValue::Range(r) => Some(r),
        AddressValue::Mac(_) => None,
    });
    // Without a zone it is for management, where a wrong password must not lock
    // everyone out.
    let management = c.interfaces.iter().filter(|i| i.zone.is_none()).filter_map(|i| Some(i.address?.range()));
    let own = own.chain(management).chain([Range { first: Ipv4Addr::new(127, 0, 0, 0), last: Ipv4Addr::new(127, 255, 255, 255) }]);
    own.chain(c.routes.iter().map(|r| one(r.gateway))).chain(listed).collect()
}

/// Who put an address on the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Administrator,
    /// Requests to web sites.
    Sites,
    /// Port scans.
    Scan,
    /// Failed logins to the firewall.
    Login,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Block {
    /// An address or a network.
    pub address: String,
    /// The rule that was broken, or what an administrator wrote.
    pub reason: String,
    pub source: Source,
    /// Seconds since 1970.
    pub until: u64,
}

pub fn range(text: &str) -> Option<Range> {
    if text.contains('/') { Some(text.parse::<Cidr>().ok()?.range()) } else { text.parse().ok().map(|a| Range { first: a, last: a }) }
}

/// Whether the configuration never blocks this.
pub fn is_spared(spared: &[Range], r: Range) -> bool {
    spared.iter().any(|s| s.overlaps(r))
}

/// Seconds of a time such as `3h59m53.2s`.
fn seconds(text: &str) -> Option<u64> {
    let mut sum = 0.0;
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (n, tail) = (rest[..end].parse::<f64>().ok()?, &rest[end..]);
        let unit = &tail[..tail.find(|c: char| c.is_ascii_digit()).unwrap_or(tail.len())];
        sum += n * match unit {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            _ => 0.0,
        };
        rest = &tail[unit.len()..];
    }
    Some(sum as u64)
}

fn read_decisions(v: &Value, now: u64) -> Vec<Block> {
    // The answer is null when there are none.
    let all = v.as_array().into_iter().flatten().filter(|d| d["type"] == "ban");
    let read = |d: &Value| {
        let address = d["value"].as_str().filter(|a| range(a).is_some())?.to_string();
        let reason = d["scenario"].as_str().unwrap_or_default().to_string();
        Some(Block { address, reason, source: Source::Sites, until: now + seconds(d["duration"].as_str()?)? })
    };
    all.filter_map(read).collect()
}

/// What CrowdSec has decided so far.
fn decisions(key: &str, now: u64) -> Result<Vec<Block>, String> {
    let head = format!("GET /v1/decisions?type=ban HTTP/1.0\r\nHost: localhost\r\nX-Api-Key: {key}\r\nUser-Agent: phoenix/1\r\n\r\n");
    let (status, body) = ask(DECISIONS, head.as_bytes(), Duration::from_secs(2))?;
    if status != 200 {
        return Err(format!("CrowdSec answers {status}"));
    }
    Ok(read_decisions(&serde_json::from_slice(&body).map_err(|e| format!("CrowdSec: {e}"))?, now))
}

/// The addresses to drop.
pub fn dropped(c: &Config, all: &BTreeSet<Range>) -> BTreeSet<Range> {
    let spared = spared(c);
    all.iter().copied().filter(|r| !is_spared(&spared, *r)).collect()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Held from a question to CrowdSec until its answer is on the list, so an
/// address that is unblocked meanwhile does not come back.
static ASKING: Mutex<()> = Mutex::new(());

/// Puts those on the list whom CrowdSec or the ruleset has found.
pub fn follow(c: &Config, accounts: &Mutex<Accounts>) -> Result<(), String> {
    let _asking = lock(&ASKING);
    let mut found = Vec::new();
    let mut errors = Vec::new();
    if c.protection.block_attackers && is_on(c) {
        match decisions(&key(RUN.as_ref()), now()) {
            Ok(all) => found = all,
            Err(e) => errors.push(e),
        }
    }
    if c.protection.block_scans {
        let until = now() + u64::from(c.protection.block_hours) * 3600;
        match system::take_scanners() {
            Ok(all) => found.extend(all.into_iter().map(|a| Block {
                address: a.to_string(),
                reason: "port scan".into(),
                source: Source::Scan,
                until,
            })),
            Err(e) => errors.push(e),
        }
    }
    let mut accounts = lock(accounts);
    for b in &found {
        accounts.block(b, now()).map_err(|e| e.to_string())?;
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join(", ")) }
}

/// Takes an address from the list. Returns whether it was there.
pub fn unblock(c: &Config, accounts: &Mutex<Accounts>, address: &str) -> Result<bool, String> {
    let _asking = lock(&ASKING);
    let there = lock(accounts).unblock(address).map_err(|e| e.to_string())?;
    if c.protection.block_attackers && is_on(c) {
        let kind = if address.contains('/') { "--range" } else { "--ip" };
        // Otherwise it would put the address there again.
        cscli(&["decisions", "delete", kind, address]).map_err(|e| format!("CrowdSec: {e}"))?;
    }
    Ok(there)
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

fn cscli(args: &[&str]) -> Result<(), String> {
    let out = Command::new("runuser")
        .args(["-u", "crowdsec", "--", "cscli", "-c"])
        .arg(Path::new(RUN).join(DIR).join("config.yaml"))
        .args(args)
        .output()
        .map_err(|e| format!("cscli: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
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
            "zones": [{"id": "wan", "name": "WAN"}],
            "interfaces": [
                {"name": "eth1", "mode": "static", "address": "10.9.0.1/24"},
                {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"}
            ],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}],
            "addresses": [{"id": "office", "name": "Office", "type": "network", "value": "203.0.113.0/24"}],
            "protection": {"never_block": ["office"]}
        }))
        .unwrap();
        let d = |value: &str, kind: &str| json!({"value": value, "type": kind, "scenario": "crowdsecurity/http-probing", "origin": "crowdsec", "duration": "3h59m53.5s"});
        let all = json!([
            d("198.51.100.7", "ban"),
            d("10.9.0.8", "ban"),
            d("198.51.100.254", "ban"),
            d("203.0.113.9", "ban"),
            d("203.0.112.0/22", "ban"),
            d("192.0.2.0/24", "ban"),
            d("192.0.2.1", "captcha"),
            d("2001:db8::1", "ban")
        ]);
        let all = read_decisions(&all, 100);
        assert_eq!((all.len(), all[0].until), (6, 100 + 4 * 3600 - 7));
        let ranges = all.iter().filter_map(|b| range(&b.address)).collect();
        let drop: Vec<_> = dropped(&c, &ranges).iter().map(ToString::to_string).collect();
        assert_eq!(drop, ["192.0.2.0-192.0.2.255", "198.51.100.7-198.51.100.7"]);
        assert_eq!(read_decisions(&Value::Null, 0), []);
        assert_eq!([seconds("1m"), seconds("250ms"), seconds("-3h"), seconds("5")], [Some(60), Some(0), None, None]);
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
