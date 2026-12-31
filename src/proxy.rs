//! Settings of Traefik, which publishes web sites.
//!
//! It listens on its own ports, because port 443 may belong to the web
//! interface of the firewall. Rules send ports 80 and 443 there, on the chosen
//! interfaces only.

use crate::{guard, model::*, nft::expand, requests, tls};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::{Map, Value, json};
use std::{collections::BTreeMap, net::Ipv4Addr, path::Path};

pub const HTTP: u16 = 10080;
pub const HTTPS: u16 = 10443;
/// Ends the name of the router that leads from http to https.
pub const REDIRECT: &str = "-http";
/// Certificates that Traefik got by ACME, with their keys.
pub const ACME_STORE: &str = "/var/lib/phoenix-traefik/acme.json";

fn sites(c: &Config) -> impl Iterator<Item = &Site> {
    c.sites.iter().filter(|s| !s.disabled)
}

pub fn is_on(c: &Config) -> bool {
    !c.proxy.interfaces.is_empty() && sites(c).next().is_some()
}

/// Settings that need a restart. YAML includes JSON.
pub fn fixed(c: &Config, dynamic: &Path, ca: &Path) -> String {
    // Many servers read X_Name like X-Name, so clients could send names that
    // only the login check may set.
    let http = json!({
        "aliasHeadersStrategy": "delete",
        "encodedCharacters": {"allowEncodedNullCharacter": false, "allowEncodedBackSlash": false},
    });
    let mut v = json!({
        "global": {"checkNewVersion": false, "sendAnonymousUsage": false},
        "log": {"level": "INFO"},
        "entryPoints": {
            "web": {"address": format!(":{HTTP}"), "http": http},
            "websecure": {"address": format!(":{HTTPS}"), "http": http, "http3": {"advertisedPort": 443}},
        },
        "accessLog": {
            "filePath": requests::FILE,
            "format": "json",
            "fields": {"headers": {"defaultMode": "drop", "names": {"User-Agent": "keep"}}},
        },
        "providers": {"file": {"filename": dynamic, "watch": true}},
    });
    if sites(c).any(|s| s.certificate.to_string() == ACME) {
        let mut acme = json!({"storage": ACME_STORE, "httpChallenge": {"entryPoint": "web"}});
        if let Some(e) = &c.proxy.acme_email {
            acme["email"] = json!(e);
        }
        if let Some(s) = &c.proxy.acme_server {
            acme["caServer"] = json!(s);
        }
        if !c.proxy.acme_ca.is_empty() {
            acme["caCertificates"] = json!([ca]);
        }
        v["certificatesResolvers"] = json!({"acme": {"acme": acme}});
    }
    v.to_string()
}

/// Settings that Traefik follows while it runs. `keys` are private keys by
/// `tls::key_id`. Traefik asks for missing certificates again when anything
/// changes, so another `attempt` is enough.
pub fn dynamic(c: &Config, keys: &BTreeMap<String, String>, attempt: u32) -> String {
    let [mut routers, mut services, mut middlewares, mut transports] = [(); 4].map(|()| Map::new());
    for s in sites(c) {
        let id = s.id.to_string();
        let hosts: Vec<_> = s.hosts.iter().map(|h| format!("Host(`{h}`)")).collect();
        let mut matches = format!("({})", hosts.join(" || "));
        if let Some(p) = &s.path {
            matches += &format!(" && PathPrefix(`{p}`)");
        }

        let mut used = Vec::new();
        let mut add_as = |suffix: &str, kind: &str, value: Value| {
            let name = format!("{id}-{suffix}");
            middlewares.insert(name.clone(), json!({ kind: value }));
            used.push(name);
        };
        let mut add = |kind: &str, value: Value| add_as(kind, kind, value);
        // Who may not come in at all goes first.
        if let Match::Only(ids) = &s.access {
            add("ipAllowList", json!({"sourceRange": networks(c, ids)}));
        }
        if let Some(n) = s.requests_per_second {
            add("rateLimit", json!({"average": n, "burst": u32::from(n) * 2}));
        }
        if s.waf {
            let ask = json!({"address": format!("http://127.0.0.1:{}/", guard::ASK), "forwardBody": true, "maxBodySize": guard::MAX_BODY});
            add_as("waf", "forwardAuth", ask);
        }
        let mut add = |kind: &str, value: Value| add_as(kind, kind, value);
        if let Some(url) = &s.login_url {
            // What the client sends under these names is removed.
            add("forwardAuth", json!({"address": url, "authResponseHeadersRegex": "(?i)^(X-Authentik-|Remote-|X-Auth-Request-)"}));
        }
        if s.hsts {
            add("headers", json!({"stsSeconds": 31_536_000}));
        }

        let encrypted = s.certificate.to_string() != PLAIN;
        let mut router = json!({"rule": matches, "service": id, "entryPoints": [if encrypted { "websecure" } else { "web" }]});
        if !used.is_empty() {
            router["middlewares"] = json!(used);
        }
        if encrypted {
            router["tls"] = if s.certificate.to_string() == ACME { json!({"certResolver": "acme"}) } else { json!({}) };
            let to_https = json!({"rule": matches, "service": id, "entryPoints": ["web"], "middlewares": ["to-https"]});
            routers.insert(format!("{id}{REDIRECT}"), to_https);
        }
        routers.insert(id.clone(), router);

        let mut balancer = json!({"servers": s.servers.iter().map(|u| json!({"url": u})).collect::<Vec<_>>()});
        if let Some(p) = &s.health_path {
            balancer["healthCheck"] = json!({"path": p, "interval": "5s", "timeout": "3s"});
        }
        if s.any_server_certificate {
            balancer["serversTransport"] = json!(id);
            transports.insert(id.clone(), json!({"insecureSkipVerify": true}));
        }
        services.insert(id, json!({"loadBalancer": balancer}));
    }
    middlewares.insert("to-https".into(), json!({"redirectScheme": {"scheme": "https", "permanent": true}}));
    middlewares.insert("attempt".into(), json!({"headers": {"customResponseHeaders": {"X-Attempt": attempt.to_string()}}}));

    // Traefik refuses empty sections.
    let sections = [("routers", routers), ("services", services), ("middlewares", middlewares), ("serversTransports", transports)];
    let http: Map<_, _> = sections.into_iter().filter(|(_, m)| !m.is_empty()).map(|(k, m)| (k.into(), m.into())).collect();
    let certificates: Vec<_> = used_certificates(c)
        .filter_map(|x| Some(json!({"certFile": x.chain, "keyFile": keys.get(&tls::certificate_key_id(&x.chain).ok()?)?})))
        .collect();
    let mut tls = json!({"options": {"default": {"minVersion": "VersionTLS12", "sniStrict": true}}});
    if !certificates.is_empty() {
        tls["certificates"] = json!(certificates);
    }
    json!({"http": http, "tls": tls}).to_string()
}

/// Own certificates that a site shows.
pub fn used_certificates(c: &Config) -> impl Iterator<Item = &Certificate> {
    c.certificates.iter().filter(|x| sites(c).any(|s| s.certificate == x.id))
}

/// Host names of sites that wait for a certificate, and names whose certificate
/// was not renewed. `store` is the text of [`ACME_STORE`].
fn acme_state(c: &Config, store: &str, soon: u64) -> (Vec<String>, Vec<String>) {
    let v: Value = serde_json::from_str(store).unwrap_or_default();
    let mut ends = BTreeMap::new();
    for x in v["acme"]["Certificates"].as_array().into_iter().flatten() {
        let pem = x["certificate"].as_str().and_then(|b| BASE64_STANDARD.decode(b).ok()).and_then(|b| String::from_utf8(b).ok());
        let end = pem.and_then(|p| tls::ends(&p)).unwrap_or(0);
        let more = x["domain"]["sans"].as_array().into_iter().flatten();
        for name in more.chain([&x["domain"]["main"]]).filter_map(Value::as_str) {
            let known = ends.entry(name.to_lowercase()).or_insert(end);
            *known = end.max(*known);
        }
    }
    let names = sites(c).filter(|s| s.certificate.to_string() == ACME).flat_map(|s| &s.hosts).map(|h| h.to_string().to_lowercase());
    let (have, missing): (Vec<_>, Vec<_>) = names.partition(|n| ends.contains_key(n));
    (missing, have.into_iter().filter(|n| ends[n] < soon).collect())
}

/// Whether a site waits for a certificate.
pub fn is_waiting(c: &Config) -> bool {
    is_on(c) && !acme_state(c, &acme_store(), 0).0.is_empty()
}

/// What is wrong with the certificates of all sites.
pub fn troubles(c: &Config, active: bool, store: &str, now: u64) -> Vec<String> {
    if !is_on(c) {
        return vec![];
    }
    let soon = now + 14 * 86400;
    let own = used_certificates(c).filter(|x| tls::ends(&x.chain).is_some_and(|e| e < soon));
    let mut out: Vec<_> = own.map(|x| format!("certificate \"{}\" ends within 14 days", x.name)).collect();
    if active {
        let (missing, old) = acme_state(c, store, soon);
        out.extend(missing.iter().map(|n| format!("{n} has no certificate yet")));
        out.extend(old.iter().map(|n| format!("the certificate of {n} was not renewed")));
    }
    out
}

fn networks(c: &Config, ids: &[Id]) -> Vec<String> {
    let ids = expand(ids, &c.address_groups);
    let ranges = c.addresses.iter().filter(|a| ids.contains(&a.id)).filter_map(|a| match a.value {
        AddressValue::Network(r) | AddressValue::Range(r) => Some(r),
        AddressValue::Mac(_) => None,
    });
    ranges.flat_map(cidrs).collect()
}

/// The networks that together are exactly this range.
fn cidrs(r: Range) -> Vec<String> {
    let (mut at, last) = (u64::from(r.first.to_bits()), u64::from(r.last.to_bits()));
    let mut out = Vec::new();
    while at <= last {
        let mut bits = if at == 0 { 32 } else { at.trailing_zeros().min(32) };
        while at + (1 << bits) - 1 > last {
            bits -= 1;
        }
        out.push(format!("{}/{}", Ipv4Addr::from_bits(at as u32), 32 - bits));
        at += 1 << bits;
    }
    out
}

/// Certificates from ACME, to copy them to the other firewall of a pair.
pub fn acme_store() -> String {
    let text = std::fs::read_to_string(ACME_STORE).unwrap_or_default();
    // Traefik may be writing it right now.
    if serde_json::from_str::<Value>(&text).is_ok_and(|v| v.is_object()) { text } else { String::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw",
            "zones": [{"id": "wan", "name": "WAN"}],
            "interfaces": [{"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"}],
            "addresses": [
                {"id": "office", "name": "Office", "type": "network", "value": "203.0.113.0/24"},
                {"id": "some", "name": "Some", "type": "range", "value": "10.0.0.5-10.0.0.8"}
            ],
            "address_groups": [{"id": "staff", "name": "Staff", "members": ["office", "some"]}],
            "proxy": {"interfaces": ["eth2"], "acme_email": "admin@example.com"},
            "sites": [
                {"id": "wiki", "name": "Wiki", "hosts": ["wiki.example.com", "docs.example.com"], "servers": ["http://10.0.0.7:8080"],
                 "certificate": "acme", "access": ["staff"], "requests_per_second": 20, "hsts": true, "waf": true,
                 "login_url": "http://10.0.0.9:9000/outpost.goauthentik.io/auth/traefik"},
                {"id": "old", "name": "Old", "hosts": ["old.example.com"], "path": "/app", "servers": ["https://10.0.0.8"],
                 "certificate": "http", "any_server_certificate": true, "health_path": "/up"},
                {"id": "off", "name": "Off", "disabled": true, "hosts": ["off.example.com"], "servers": ["http://10.0.0.8"], "certificate": "acme"}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn settings() {
        let c = config();
        assert_eq!(c.problems(), Vec::<String>::new());
        assert!(is_on(&c));
        let v: Value = serde_json::from_str(&dynamic(&c, &BTreeMap::new(), 0)).unwrap();
        let r = &v["http"]["routers"];
        assert_eq!(r["wiki"]["rule"], "(Host(`wiki.example.com`) || Host(`docs.example.com`))");
        assert_eq!(r["wiki"]["middlewares"], json!(["wiki-ipAllowList", "wiki-rateLimit", "wiki-waf", "wiki-forwardAuth", "wiki-headers"]));
        assert_eq!(r["wiki"]["tls"]["certResolver"], "acme");
        assert_eq!(r["wiki-http"]["middlewares"], json!(["to-https"]));
        assert_eq!(r["old"]["rule"], "(Host(`old.example.com`)) && PathPrefix(`/app`)");
        assert_eq!((r["old"]["entryPoints"][0].as_str(), r["old-http"].is_null(), r["off"].is_null()), (Some("web"), true, true));
        let m = &v["http"]["middlewares"]["wiki-ipAllowList"]["ipAllowList"]["sourceRange"];
        assert_eq!(*m, json!(["203.0.113.0/24", "10.0.0.5/32", "10.0.0.6/31", "10.0.0.8/32"]));
        assert_eq!(v["http"]["services"]["old"]["loadBalancer"]["serversTransport"], "old");

        let f: Value = serde_json::from_str(&fixed(&c, "/d".as_ref(), "/ca".as_ref())).unwrap();
        assert_eq!(f["certificatesResolvers"]["acme"]["acme"]["email"], "admin@example.com");
        assert!(f["certificatesResolvers"]["acme"]["acme"]["caServer"].is_null());
    }

    #[test]
    fn wrong_sites() {
        let good = serde_json::to_value(config()).unwrap();
        for (at, value, want) in [
            ("/interfaces/0/allow", json!(["https"]), "port 443 of eth2 already leads"),
            ("/proxy/interfaces", json!([]), "choose the interfaces"),
            ("/proxy/interfaces", json!(["eth9"]), "no interface eth9"),
            ("/sites/0/hosts", json!([]), "no host names"),
            ("/sites/0/servers", json!([]), "no servers"),
            ("/sites/0/servers", json!(["http://198.51.100.1:443"]), "is this firewall"),
            ("/sites/0/servers", json!(["http://127.0.0.1"]), "is this firewall"),
            ("/sites/0/servers", json!(["http://10.0.0.1/x"]), "must end after"),
            ("/sites/0/certificate", json!("nope"), "unknown certificate nope"),
            ("/sites/0/access", json!(["nope"]), "unknown nope"),
            ("/sites/0/requests_per_second", json!(0), "1 or higher"),
            ("/sites/1", good["sites"][0].clone(), "has wiki.example.com as well"),
        ] {
            let mut v = good.clone();
            *v.pointer_mut(at).unwrap_or(&mut Value::Null) = value.clone();
            if v == good {
                let (parent, key) = at.rsplit_once('/').unwrap();
                v.pointer_mut(parent).unwrap()[key] = value;
            }
            let c: Config = serde_json::from_value(v).unwrap();
            let all = c.problems();
            assert!(all.iter().any(|p| p.contains(want)), "{at}: {all:?}");
        }
        for bad in ["ftp://x", "http://", "http://a b", "http://x/`)", "http://x:0", "http://u@x"] {
            assert!(bad.parse::<Url>().is_err(), "{bad}");
        }
    }

    #[test]
    fn missing_certificates() {
        let c = config();
        let mut p = rcgen::CertificateParams::new(vec!["wiki.example.com".into()]).unwrap();
        p.not_after = rcgen::date_time_ymd(2027, 1, 1);
        let pem = p.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().pem();
        let store =
            json!({"acme": {"Certificates": [{"domain": {"main": "Wiki.example.com"}, "certificate": BASE64_STANDARD.encode(pem)}]}})
                .to_string();
        let january = 1_798_761_600;
        let docs = "docs.example.com has no certificate yet";
        assert_eq!(troubles(&c, true, &store, january - 20 * 86400), [docs]);
        assert_eq!(troubles(&c, true, &store, january), [docs, "the certificate of wiki.example.com was not renewed"]);
        assert_eq!(troubles(&c, true, "", 0).len(), 2);
        assert_eq!(troubles(&c, false, "", 0), Vec::<String>::new());
    }

    #[test]
    fn ranges() {
        let of = |s: &str| cidrs(s.parse().unwrap());
        assert_eq!(of("0.0.0.0-255.255.255.255"), ["0.0.0.0/0"]);
        assert_eq!(of("255.255.255.254-255.255.255.255"), ["255.255.255.254/31"]);
        assert_eq!(of("10.0.0.1-10.0.0.1"), ["10.0.0.1/32"]);
    }

    #[test]
    fn own_certificates() {
        let made = rcgen::generate_simple_self_signed(vec!["old.example.com".into()]).unwrap();
        let mut v = serde_json::to_value(config()).unwrap();
        v["certificates"] = json!([{"id": "mine", "name": "Mine", "chain": made.cert.pem()}]);
        v["sites"][1]["certificate"] = json!("mine");
        let c: Config = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let (id, key) = tls::read_key(&format!("noise\n{}", made.signing_key.serialize_pem())).unwrap();
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(tls::certificate_key_id(&made.cert.pem()).unwrap(), id);
        let d: Value = serde_json::from_str(&dynamic(&c, &BTreeMap::from([(id, key.clone())]), 0)).unwrap();
        assert_eq!(d["tls"]["certificates"][0]["keyFile"], json!(key));
        v["sites"][1]["hosts"] = json!(["other.example.com"]);
        let c: Config = serde_json::from_value(v).unwrap();
        assert_eq!(c.problems(), ["site \"Old\": certificate \"Mine\" is not for other.example.com"]);
        assert!(tls::read_key("nothing").is_err());
    }
}
