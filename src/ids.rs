//! Finds attacks in the traffic of chosen zones, by known patterns.
//!
//! Suricata gets a copy of the packets, so it can neither delay nor break
//! anything. Its alerts go to a database, and the outside address of a serious
//! one can go to the list of blocked addresses.

use crate::{
    accounts::Accounts,
    guard::{Block, Source},
    lists::{self, Attempt},
    model::{Cidr, Config, Nic},
    requests,
    store::now,
    syslog::{Forwarder, Severity},
    tail::{self, Tail},
};
use rusqlite::{Connection, OpenFlags, params, params_from_iter, types::Value as Sql};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    thread,
    time::Duration,
};

pub const SERVICE: &str = "phoenix-suricata";
pub const FILE: &str = "/var/log/phoenix-suricata/eve.json";
/// Rules that are in use.
pub const RULES: &str = "/var/lib/phoenix-suricata/detection.rules";
/// Emerging Threats Open, under the BSD license.
const SOURCE: &str = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz";
const AGAIN: u64 = 86400;
const OLD: u64 = 7 * 86400;
const MAX_ARCHIVE: u64 = 64 << 20;
const MAX_RULES: u64 = 256 << 20;
const MAX_DATABASE: u64 = 256 << 20;

/// Counts new sets of rules.
static CHANGES: AtomicU64 = AtomicU64::new(1);

pub fn changes() -> u64 {
    CHANGES.load(Relaxed)
}

/// The adapters to listen on. Tunnels are left out: their packets also pass
/// another interface.
pub fn nics(c: &Config) -> Vec<Nic> {
    let wanted = |z: &Option<_>| z.as_ref().is_some_and(|z| c.detection.zones.contains(z));
    c.interfaces.iter().filter(|i| wanted(&i.zone)).map(|i| i.name.clone()).collect()
}

pub fn is_on(c: &Config) -> bool {
    !nics(c).is_empty()
}

/// What is protected: private networks, our own addresses, and networks that
/// do not lead to a gateway.
fn home(c: &Config) -> Vec<Cidr> {
    let fixed = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].iter().filter_map(|n| n.parse().ok());
    let own = c.interfaces.iter().filter_map(|i| i.address).map(|a| {
        let outside = c.routes.iter().any(|r| a.range().contains(r.gateway));
        if outside { Cidr { addr: a.addr, len: 32 } } else { a.network() }
    });
    fixed.chain(own).collect()
}

/// Settings of Suricata, and the rules that administrators ignore.
pub fn files(c: &Config, share: &str, there: impl Fn(&Nic) -> bool) -> [(&'static str, String); 2] {
    let home = format!("[{}]", home(c).iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
    let mut groups = json!({"HOME_NET": home, "EXTERNAL_NET": "!$HOME_NET", "AIM_SERVERS": "$EXTERNAL_NET"});
    for name in [
        "HTTP_SERVERS",
        "SMTP_SERVERS",
        "SQL_SERVERS",
        "DNS_SERVERS",
        "TELNET_SERVERS",
        "DC_SERVERS",
        "DNP3_SERVER",
        "DNP3_CLIENT",
        "MODBUS_CLIENT",
        "MODBUS_SERVER",
        "ENIP_CLIENT",
        "ENIP_SERVER",
    ] {
        groups[name] = json!("$HOME_NET");
    }
    let listen = nics(c).into_iter().filter(there).enumerate().map(|(n, nic)| {
        // Adapters join packets, so blocks must hold more than one frame.
        json!({
            "interface": nic, "cluster-id": 90 + n, "cluster-type": "cluster_flow", "defrag": true, "tpacket-v3": true,
            "ring-size": 2048, "block-size": 1 << 20, "checksum-checks": "no",
        })
    });
    let config = json!({
        "vars": {"address-groups": groups, "port-groups": {
            "HTTP_PORTS": "80", "SHELLCODE_PORTS": "!80", "ORACLE_PORTS": "1521", "SSH_PORTS": "22", "DNP3_PORTS": "20000", "MODBUS_PORTS": "502",
            "FILE_DATA_PORTS": "[$HTTP_PORTS,110,143]", "FTP_PORTS": "21", "GENEVE_PORTS": "6081", "VXLAN_PORTS": "4789", "TEREDO_PORTS": "3544",
            "SIP_PORTS": "[5060,5061]",
        }},
        "default-log-dir": Path::new(FILE).parent(),
        "stats": {"enabled": false},
        "outputs": [{"eve-log": {"enabled": true, "filetype": "regular", "filename": "eve.json", "types": [{"alert": {"metadata": true}}]}}],
        "logging": {"default-log-level": "warning", "outputs": [{"console": {"enabled": true}}]},
        "af-packet": listen.collect::<Vec<_>>(),
        "runmode": "workers",
        "unix-command": {"enabled": false},
        "flow": {"memcap": "64mb", "hash-size": 32768, "prealloc": 1000},
        "stream": {"memcap": "64mb", "checksum-validation": false, "reassembly": {"memcap": "128mb", "depth": "1mb"}},
        // As deep as the stream. The default is 100 KB.
        "app-layer": {"protocols": {"http": {"enabled": "yes", "libhtp": {"default-config": {
            "personality": "IDS", "request-body-limit": "1mb", "response-body-limit": "1mb",
        }}}}},
        "classification-file": format!("{share}/classification.config"),
        "reference-config-file": format!("{share}/reference.config"),
        "threshold-file": "/run/phoenix/suricata.ignored",
        "default-rule-path": Path::new(RULES).parent(),
        "rule-files": ["detection.rules"],
    });
    let ignored: String = c.detection.ignore.iter().map(|n| format!("suppress gen_id 1, sig_id {n}\n")).collect();
    [("suricata.yaml", format!("%YAML 1.1\n---\n{config:#}\n")), ("suricata.ignored", ignored)]
}

// ---- Rules ----

/// Where the rules of this configuration come from, and which it takes.
fn wanted(c: &Config) -> (String, String) {
    let url = c.detection.source.as_ref().map_or(SOURCE.to_string(), ToString::to_string);
    let kind = if c.detection.all_rules { "all" } else { "serious" };
    (format!("{kind} {url}"), url)
}

/// Time and kind in the first line.
fn state(path: &Path, c: &Config) -> (u64, usize) {
    let Ok(text) = fs::read_to_string(path) else { return (0, 0) };
    let head = text.lines().next().and_then(|l| l.strip_prefix("# ")?.split_once(' '));
    match head {
        Some((time, kind)) if kind == wanted(c).0 => (time.parse().unwrap_or(0), text.lines().count() - 1),
        _ => (0, 0),
    }
}

/// Most rules only inform. The others are kept, with those they build on.
fn choose(text: &str, all: bool) -> String {
    let serious = |l: &str| {
        let severe = l.contains("signature_severity Major") || l.contains("signature_severity Critical");
        severe && l.contains("confidence High") || l.contains("noalert;")
    };
    let mut out = String::new();
    for l in text.lines().filter(|l| l.starts_with("alert ") && (all || serious(l))) {
        out += l;
        out.push('\n');
    }
    out
}

fn unpack(archive: Vec<u8>) -> Result<String, String> {
    let failed = |e: io::Error| format!("tar: {e}");
    let mut child = Command::new("runuser")
        .args(["-u", "nobody", "--", "tar", "-xzO", "--wildcards", "*.rules"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed)?;
    let mut input = child.stdin.take();
    let writer = thread::spawn(move || input.as_mut().map(|i| i.write_all(&archive)));
    let mut text = Vec::new();
    let read = child.stdout.take().map(|o| o.take(MAX_RULES).read_to_end(&mut text));
    let ok = child.wait().map_err(failed)?.success();
    let _ = writer.join();
    if !ok || !matches!(read, Some(Ok(_))) {
        return Err("it is not a tar.gz file with rules".into());
    }
    Ok(String::from_utf8_lossy(&text).into_owned())
}

pub fn is_due(c: &Config, last: &Attempt, now: u64) -> bool {
    let (kind, _) = wanted(c);
    is_on(c) && if last.url == kind { last.next <= now } else { state(RULES.as_ref(), c).0 + AGAIN <= now }
}

/// Fetches the rules. A failure leaves the old ones.
pub fn fetch(c: &Config) -> Attempt {
    let (kind, url) = wanted(c);
    let get = || {
        let rules = choose(&unpack(lists::download(&url, MAX_ARCHIVE)?)?, c.detection.all_rules);
        if rules.is_empty() {
            return Err("there are no rules in it".to_string());
        }
        lists::write(RULES.as_ref(), &format!("# {} {kind}\n{rules}", now())).map_err(|e| e.to_string())?;
        CHANGES.fetch_add(1, Relaxed);
        Ok(())
    };
    let error = get().err();
    Attempt { url: kind, next: now() + if error.is_some() { lists::RETRY } else { AGAIN }, error }
}

#[derive(Serialize)]
pub struct Status {
    pub on: bool,
    pub rules: usize,
    /// When they were fetched, 0 if never.
    pub updated: u64,
    pub error: Option<String>,
}

pub fn status(c: &Config, last: &Attempt) -> Status {
    let (updated, rules) = state(RULES.as_ref(), c);
    Status { on: is_on(c), rules, updated, error: last.error.clone().filter(|_| last.url == wanted(c).0) }
}

pub fn trouble(c: &Config, last: &Attempt, now: u64) -> Option<String> {
    let bad = is_on(c) && last.error.is_some() && state(RULES.as_ref(), c).0 + OLD < now;
    bad.then(|| "the rules for attack detection cannot be fetched".into())
}

// ---- Alerts ----

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Entry {
    pub id: u64,
    pub time: u64,
    pub zone: String,
    pub protocol: String,
    pub source: Ipv4Addr,
    pub source_port: u16,
    pub destination: Ipv4Addr,
    pub destination_port: u16,
    /// Number and name of the rule.
    pub rule: u32,
    pub name: String,
    pub category: String,
    pub serious: bool,
    /// The host name, and the path without what follows a question mark.
    pub about: String,
}

/// What the rule says about itself. Without that, its category decides.
fn is_serious(alert: &Value) -> bool {
    let says = |key: &str, words: &[&str]| {
        let all = alert["metadata"][key].as_array().filter(|a| !a.is_empty())?;
        Some(all.iter().any(|v| v.as_str().is_some_and(|v| words.contains(&v))))
    };
    says("signature_severity", &["Major", "Critical"]).unwrap_or(alert["severity"] == 1) && says("confidence", &["High"]).unwrap_or(true)
}

fn parse(line: &str, zones: &[(String, String)]) -> Option<Entry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let a = &v["alert"];
    let cut = |v: &Value, max: usize| v.as_str().unwrap_or_default().chars().take(max).collect::<String>();
    let port = |k: &str| v[k].as_u64().and_then(|p| p.try_into().ok()).unwrap_or(0);
    let nic = v["in_iface"].as_str().unwrap_or_default();
    let about = if v["http"].is_object() {
        cut(&v["http"]["hostname"], 253) + cut(&v["http"]["url"], 1000).split('?').next().unwrap_or_default()
    } else if v["tls"].is_object() {
        cut(&v["tls"]["sni"], 253)
    } else {
        let d = &v["dns"];
        let names = [&d["rrname"], &d["query"][0]["rrname"], &d["queries"][0]["rrname"]];
        names.into_iter().find(|n| n.is_string()).map(|n| cut(n, 253)).unwrap_or_default()
    };
    Some(Entry {
        id: 0,
        time: requests::time(v["timestamp"].as_str()?)?,
        zone: zones.iter().find(|(n, _)| n == nic).map_or(nic, |(_, z)| z).into(),
        protocol: cut(&v["proto"], 10).to_lowercase(),
        source: v["src_ip"].as_str()?.parse().ok()?,
        source_port: port("src_port"),
        destination: v["dest_ip"].as_str()?.parse().ok()?,
        destination_port: port("dest_port"),
        rule: a["signature_id"].as_u64()?.try_into().ok()?,
        name: cut(&a["signature"], 300),
        category: cut(&a["category"], 100),
        serious: is_serious(a),
        about,
    })
}

/// Whom to block for this: the side that is not ours. Only for TCP, where the
/// sender of a session cannot be forged.
fn attacker(e: &Entry, home: &[Cidr]) -> Option<Ipv4Addr> {
    let ours = |a: Ipv4Addr| home.iter().any(|n| n.range().contains(a));
    if !e.serious || e.protocol != "tcp" {
        return None;
    }
    match (ours(e.source), ours(e.destination)) {
        (false, true) => Some(e.source),
        (true, false) => Some(e.destination),
        _ => None,
    }
}

struct Reader {
    db: Connection,
    tail: Tail,
}

impl Reader {
    fn new(database: &Path, path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(database)?;
        db.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             {}
             CREATE TABLE IF NOT EXISTS threat (
                 id INTEGER PRIMARY KEY, time INTEGER NOT NULL, zone TEXT NOT NULL, protocol TEXT NOT NULL, src INTEGER NOT NULL,
                 sport INTEGER NOT NULL, dst INTEGER NOT NULL, dport INTEGER NOT NULL, rule INTEGER NOT NULL, name TEXT NOT NULL,
                 category TEXT NOT NULL, serious INTEGER NOT NULL, about TEXT NOT NULL) STRICT;",
            tail::TABLE
        ))?;
        Ok(Reader { db, tail: Tail::new(path) })
    }

    /// Saves the next alerts. `None` at the end of the file.
    fn step(&mut self, zones: &[(String, String)]) -> io::Result<Option<Vec<Entry>>> {
        let Some((text, position)) = self.tail.read(&self.db)? else { return Ok(None) };
        let mut new: Vec<_> = text.lines().filter_map(|l| parse(l, zones)).collect();
        let mut save = || {
            let t = self.db.transaction()?;
            for e in &mut new {
                t.prepare_cached("INSERT INTO threat VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)")?.execute(
                    params![
                        e.time,
                        e.zone,
                        e.protocol,
                        e.source.to_bits(),
                        e.source_port,
                        e.destination.to_bits(),
                        e.destination_port,
                        e.rule,
                        e.name,
                        e.category,
                        e.serious,
                        e.about
                    ],
                )?;
                e.id = t.last_insert_rowid().unsigned_abs();
            }
            position.save(&t)?;
            t.commit()?;
            crate::logs::prune(&self.db, "threat", MAX_DATABASE)
        };
        save().map_err(io::Error::other)?;
        Ok(Some(new))
    }
}

/// Reads for ever. `config` returns a new configuration after a commit.
pub fn collect(
    database: &Path,
    syslog: Arc<Forwarder>,
    mut config: impl FnMut() -> Option<Config> + Send + 'static,
    mut block: impl FnMut(&Block) + Send + 'static,
) -> rusqlite::Result<()> {
    let mut r = Reader::new(database, FILE.as_ref())?;
    thread::spawn(move || {
        let mut c: Option<Config> = None;
        let mut last = None;
        loop {
            thread::sleep(Duration::from_secs(1));
            c = config().or(c);
            let Some(c) = &c else { continue };
            let error = round(&mut r, c, &syslog, &mut block).err().map(|e| e.to_string());
            if let Some(e) = error.as_ref().filter(|_| error != last) {
                eprintln!("log of threats: {e}, trying again");
            }
            last = error;
        }
    });
    Ok(())
}

fn round(r: &mut Reader, c: &Config, syslog: &Forwarder, block: &mut impl FnMut(&Block)) -> io::Result<()> {
    let zone = |i: &crate::model::Interface| c.zones.iter().find(|z| Some(&z.id) == i.zone.as_ref()).map(|z| z.name.to_string());
    let zones: Vec<_> = c.interfaces.iter().filter_map(|i| Some((i.name.to_string(), zone(i)?))).collect();
    let home = home(c);
    loop {
        while let Some(new) = r.step(&zones)? {
            for e in &new {
                syslog.send("threat", if e.serious { Severity::Warning } else { Severity::Info }, e);
                // After a stop, old alerts block nobody.
                let fresh = e.time + 600 > now();
                if let Some(a) = attacker(e, &home).filter(|_| c.detection.block && fresh) {
                    let until = now() + u64::from(c.protection.block_hours) * 3600;
                    block(&Block { address: a.to_string(), reason: e.name.clone(), source: Source::Threat, until });
                }
            }
        }
        if !r.tail.replace(SERVICE, "HUP")? {
            return Ok(());
        }
        while r.step(&zones)?.is_some() {}
        r.tail.next();
    }
}

/// Puts someone on the list. What is never blocked is left out when it is used.
pub fn block(accounts: &Mutex<Accounts>, b: &Block) {
    if let Err(e) = accounts.lock().unwrap_or_else(PoisonError::into_inner).block(b, now()) {
        eprintln!("blocking {}: {e}", b.address);
    }
}

/// Every given field must match.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filter {
    /// Address or network, on either side.
    pub address: Option<String>,
    /// Part of the name of the rule, or its number.
    pub rule: Option<String>,
    /// Part of the host name or path.
    pub about: Option<String>,
    pub serious: Option<bool>,
    /// Seconds since 1970.
    pub since: Option<u64>,
    pub until: Option<u64>,
    /// Only alerts older than this id, for the next page.
    pub before: Option<u64>,
    pub limit: Option<u32>,
}

/// Newest first.
pub fn search(database: &Path, f: &Filter) -> Result<Vec<Entry>, String> {
    let (mut tests, mut values) = (vec!["1".to_string()], Vec::<Sql>::new());
    let number = |n: u64| Sql::from(i64::try_from(n).unwrap_or(i64::MAX));
    // `?` stands for the values, in this order.
    let mut add = |test: &str, v: Vec<Sql>| {
        tests.push(test.into());
        values.extend(v);
    };
    if let Some(text) = &f.address {
        let net: Cidr = if text.contains('/') { text.parse() } else { format!("{text}/32").parse() }?;
        let (first, last) = (number(net.range().first.to_bits().into()), number(net.range().last.to_bits().into()));
        add("(src BETWEEN ? AND ? OR dst BETWEEN ? AND ?)", vec![first.clone(), last.clone(), first, last]);
    }
    if let Some(r) = &f.rule {
        // instr() has no special characters.
        add("(0 < instr(lower(name), ?) OR CAST(rule AS TEXT) = ?)", vec![r.to_lowercase().into(), r.clone().into()]);
    }
    if let Some(a) = &f.about {
        add("0 < instr(lower(about), ?)", vec![a.to_lowercase().into()]);
    }
    if let Some(s) = f.serious {
        add("serious = ?", vec![s.into()]);
    }
    for (test, n) in [("time >= ?", f.since), ("time <= ?", f.until), ("id < ?", f.before)] {
        if let Some(n) = n {
            add(test, vec![number(n)]);
        }
    }
    let limit = f.limit.unwrap_or(100).min(1000);
    let failed = |e: rusqlite::Error| format!("log of threats: {e}");
    let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(failed)?;
    let sql = format!("SELECT * FROM threat WHERE {} ORDER BY id DESC LIMIT {limit}", tests.join(" AND "));
    let mut q = db.prepare(&sql).map_err(failed)?;
    let rows = q.query_map(params_from_iter(values), |r| {
        Ok(Entry {
            id: r.get(0)?,
            time: r.get(1)?,
            zone: r.get(2)?,
            protocol: r.get(3)?,
            source: Ipv4Addr::from_bits(r.get(4)?),
            source_port: r.get(5)?,
            destination: Ipv4Addr::from_bits(r.get(6)?),
            destination_port: r.get(7)?,
            rule: r.get(8)?,
            name: r.get(9)?,
            category: r.get(10)?,
            serious: r.get(11)?,
            about: r.get(12)?,
        })
    });
    rows.and_then(Iterator::collect).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw", "zones": [{"id": "lan", "name": "LAN"}, {"id": "wan", "name": "WAN"}],
            "interfaces": [
                {"name": "eth1", "zone": "lan", "mode": "static", "address": "203.0.113.1/28"},
                {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"}
            ],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}],
            "detection": {"zones": ["lan"], "ignore": ["2000009"]}
        }))
        .unwrap()
    }

    #[test]
    fn settings() {
        let c = config();
        let [(_, yaml), (_, ignored)] = files(&c, "/share", |_| true);
        let v: Value = serde_json::from_str(yaml.strip_prefix("%YAML 1.1\n---\n").unwrap()).unwrap();
        let home = "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,203.0.113.0/28,198.51.100.1/32]";
        assert_eq!(v["vars"]["address-groups"]["HOME_NET"], home);
        assert_eq!((v["af-packet"].as_array().unwrap().len(), &v["af-packet"][0]["interface"]), (1, &json!("eth1")));
        assert_eq!(ignored, "suppress gen_id 1, sig_id 2000009\n");
        assert!(is_on(&c) && !is_on(&Config { detection: Default::default(), ..c }));
    }

    #[test]
    fn rules() {
        let text = "# alert off\nalert a (metadata:confidence High, signature_severity Major;)\nalert b (metadata:confidence Low, signature_severity Major;)\n\
                    alert c (flowbits:noalert; metadata:signature_severity Informational;)\ndrop d (metadata:confidence High, signature_severity Critical;)\n";
        assert_eq!(choose(text, false).lines().map(|l| &l[6..7]).collect::<String>(), "ac");
        assert_eq!(choose(text, true).lines().count(), 3);
    }

    #[test]
    fn seriousness() {
        let is = |priority: u8, metadata: Value| is_serious(&json!({"severity": priority, "metadata": metadata}));
        assert!(is(1, Value::Null) && !is(2, Value::Null));
        assert!(is(3, json!({"signature_severity": ["Major"], "confidence": ["High"]})));
        assert!(!is(1, json!({"signature_severity": ["Informational"], "confidence": ["High"]})));
        assert!(!is(1, json!({"signature_severity": ["Critical"], "confidence": ["Low"]})));
    }

    #[test]
    fn alerts() {
        let d = tempfile::tempdir().unwrap();
        let (path, database) = (d.path().join("eve.json"), d.path().join("threats.db"));
        let line = |source: &str, to: &str, proto: &str, extra: Value| {
            let mut v = json!({
                "timestamp": "2026-12-31T00:35:01.123456+0000", "event_type": "alert", "in_iface": "eth1", "src_ip": source, "src_port": 40000,
                "dest_ip": to, "dest_port": 80, "proto": proto,
                "alert": {"signature_id": 2000001, "signature": "ET 100% Bad", "category": "Trojan", "severity": 1}
            });
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            v.to_string()
        };
        let text = [
            line("203.0.113.5", "192.0.2.1", "TCP", json!({"http": {"hostname": "bad.example.com", "url": "/x?key=secret"}})),
            line("192.0.2.2", "203.0.113.5", "TCP", json!({"tls": {"sni": "a.example.com"}})),
            line("192.0.2.3", "203.0.113.5", "UDP", json!({"dns": {"queries": [{"rrname": "b.example.com"}]}})),
            line("2001:db8::1", "2001:db8::2", "TCP", json!({})),
        ];
        fs::write(&path, text.join("\n") + "\n").unwrap();
        let mut r = Reader::new(&database, &path).unwrap();
        let got = r.step(&[("eth1".into(), "LAN".into())]).unwrap().unwrap();
        assert_eq!(got.iter().map(|e| &*e.about).collect::<Vec<_>>(), ["bad.example.com/x", "a.example.com", "b.example.com"]);
        assert_eq!((&*got[0].zone, got[0].time, got[0].serious), ("LAN", 1_798_677_301, true));
        let home = home(&config());
        let whom: Vec<_> = got.iter().map(|e| attacker(e, &home).map(|a| a.to_string())).collect();
        assert_eq!(whom, [Some("192.0.2.1".into()), Some("192.0.2.2".into()), None]);
        assert!(r.step(&[]).unwrap().is_none());

        let find = |f: Filter| search(&database, &f).unwrap().into_iter().map(|e| e.id).collect::<Vec<_>>();
        assert_eq!(find(Filter::default()), [3, 2, 1]);
        assert_eq!(find(Filter { address: Some("192.0.2.2/31".into()), rule: Some("100% b".into()), ..Filter::default() }), [3, 2]);
        assert_eq!(find(Filter { rule: Some("2000001".into()), about: Some("BAD".into()), serious: Some(true), ..Filter::default() }), [1]);
        assert_eq!(find(Filter { before: Some(3), since: Some(1), limit: Some(1), ..Filter::default() }), [2]);
    }
}
