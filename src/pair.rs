//! Keeps two firewalls the same.
//!
//! Each asks the other once a second and takes what is newer: the committed
//! configuration, the accounts, and the DHCP leases of the active one. They
//! know each other by a shared key and by their certificates, both exchanged
//! once with a code that an administrator carries over.

use crate::{
    accounts::{PairKey, Shared, random_text},
    api::App,
    guard::Block,
    ha, leases, lists,
    model::{Config, Id, Mode},
    proxy, release,
    store::{Apply, Store, Version, now},
    syslog::Severity,
    system, tls,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned, pki_types::ServerName};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

const CODE_SECONDS: u64 = 15 * 60;
/// Bytes of the certificate's hash in a code.
const PIN: usize = 16;
/// The other firewall counts as gone after this many seconds without answer.
const GONE: u64 = 5;
/// Seconds until a version that could not be applied is tried again.
const RETRY: u64 = 60;
const MAX_ANSWER: u64 = 256 << 20;

/// What a firewall tells the other one about itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub node: u8,
    pub hostname: String,
    pub active: bool,
    pub suspended: bool,
    pub release: String,
    pub alerts: usize,
    /// Number and time of the running version. None while that may change.
    pub version: Option<(u32, u64)>,
    pub accounts: (u64, u64),
    /// Hash of the DHCP leases.
    pub leases: String,
    /// Hash of the certificates from ACME.
    #[serde(default)]
    pub acme: String,
    /// Hash of the blocked addresses.
    #[serde(default)]
    pub blocks: String,
    /// Hash of the lists from the web.
    #[serde(default)]
    pub lists: String,
    /// Where it can be reached besides the link, when DHCP gives the address.
    #[serde(default)]
    pub addresses: Vec<Ipv4Addr>,
}

/// The answer has only what is newer than what the question reported.
#[derive(Serialize, Deserialize)]
pub struct Answer {
    report: Report,
    /// Read later, because another release may have fields we do not know.
    version: Option<Value>,
    accounts: Option<Shared>,
    leases: Option<String>,
    #[serde(default)]
    acme: Option<String>,
    #[serde(default)]
    blocks: Option<Vec<Block>>,
    #[serde(default)]
    lists: Option<Vec<(Id, String)>>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Peer {
    #[serde(flatten)]
    pub report: Report,
    pub seen: u64,
    /// Whether it answers on the link, not only on another interface.
    pub on_link: bool,
}

/// What this firewall knows about its pair, for administrators.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Status {
    /// High availability is on in the running configuration.
    pub configured: bool,
    /// Another firewall has joined.
    pub paired: bool,
    pub report: Report,
    pub peer: Option<Peer>,
    /// Why the settings of the other firewall could not be taken over.
    pub error: Option<String>,
}

impl Status {
    /// The other firewall, if it answers.
    fn there(&self) -> Option<&Peer> {
        self.peer.as_ref().filter(|p| p.seen + GONE > now())
    }

    /// Name of the other firewall if changes belong there. When nobody is
    /// active, both accept them, so nobody is ever locked out.
    pub fn changes_belong_to(&self) -> Option<&str> {
        self.there().filter(|p| self.configured && !self.report.active && p.report.active).map(|p| p.report.hostname.as_str())
    }

    /// Refuses changes that would tear a working pair apart.
    pub fn may_commit(&self, old: &Config, new: &Config) -> Result<(), &'static str> {
        let link = |c: &Config| (c.ha.clone(), c.ha_link().cloned());
        if self.configured && self.paired && self.there().is_some() && link(old) != link(new) {
            return Err("shut the other firewall down before you change high availability, or both become active");
        }
        Ok(())
    }

    /// What is worth an alert. The texts do not change while it lasts.
    pub fn troubles(&self) -> Vec<String> {
        if !self.configured {
            return vec![];
        }
        let mut out = Vec::new();
        match self.there() {
            _ if !self.paired => out.push("high availability is on, but no other firewall has joined"),
            None => out.push("the other firewall cannot be reached"),
            Some(p) => {
                if !p.on_link {
                    out.push("the other firewall does not answer on the high availability link");
                }
                if p.report.release != self.report.release {
                    out.push("the two firewalls have different releases");
                }
            }
        }
        if self.error.is_some() {
            out.push("the settings of the other firewall cannot be used here");
        }
        if self.report.suspended {
            out.push("this firewall is suspended");
        }
        out.into_iter().map(String::from).collect()
    }
}

#[derive(Default)]
pub struct Pair {
    pub status: Status,
    /// Hash of a code that lets another firewall join, and its end.
    offer: Option<([u8; 32], u64)>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hash_blocks(all: &[Block]) -> String {
    hex(&hash(&serde_json::to_string(all).unwrap_or_default()))
}

fn hash(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn leases_of_kea() -> String {
    leases::export(leases::DIR.as_ref()).unwrap_or_default()
}

fn report<A: Apply>(app: &App<A>, store: Option<&mut Store<A>>, config: &Config, leases: &str) -> Result<Report, String> {
    let accounts = lock(&app.accounts);
    let (node, revision) = (accounts.node().map_err(|e| e.to_string())?, accounts.revision().map_err(|e| e.to_string())?);
    let blocks = hash_blocks(&accounts.blocks(now()).map_err(|e| e.to_string())?);
    drop(accounts);
    let (active, version) = match store {
        Some(s) => (s.system().active(), s.settled().map_err(|e| e.to_string())?),
        None => (lock(&app.pair).status.report.active, None),
    };
    Ok(Report {
        node,
        hostname: config.local(node).hostname.to_string(),
        active,
        suspended: ha::is_set(ha::DIR.as_ref(), ha::SUSPENDED),
        release: release::running(),
        alerts: lock(&app.alerts).active().len(),
        version,
        accounts: revision,
        leases: hex(&hash(leases)),
        acme: hex(&hash(&proxy::acme_store())),
        blocks,
        lists: lists::hash(lists::DIR.as_ref()),
        addresses: addresses(config),
    })
}

/// Current addresses of interfaces for management that use DHCP.
fn addresses(c: &Config) -> Vec<Ipv4Addr> {
    let wanted = |name: &str| c.interfaces.iter().any(|i| i.zone.is_none() && i.mode == Mode::Dhcp && i.name.to_string() == name);
    if !c.interfaces.iter().any(|i| i.zone.is_none() && i.mode == Mode::Dhcp) {
        return vec![];
    }
    let all = system::adapters().unwrap_or_default().into_iter().filter(|a| wanted(&a.name)).flat_map(|a| a.addresses);
    all.filter_map(|a| a.split('/').next()?.parse().ok()).collect()
}

/// Remembers over a restart where the other firewall was last. Without this, a
/// restart while the link is cut would make both active.
fn last_addresses(file: &Path) -> Vec<Ipv4Addr> {
    std::fs::read(file).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
}

/// Whether a request comes from the other firewall.
pub fn is_peer<A>(app: &App<A>, key: &str) -> Result<bool, String> {
    let pair = lock(&app.accounts).pair().map_err(|e| e.to_string())?;
    // Comparing hashes tells nothing by the time it takes.
    Ok(pair.is_some_and(|p| hash(&p.key) == hash(key)))
}

pub fn answer<A: Apply>(app: &App<A>, theirs: &Report) -> Result<Answer, String> {
    // During a commit the lock is held for long, and the other firewall must
    // not take that for a failure.
    let mut store = match app.store.try_lock() {
        Ok(s) => Some(s),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    let kea = leases_of_kea();
    let mut version = None;
    let report = match &mut store {
        None => Report { version: None, ..lock(&app.pair).status.report.clone() },
        Some(s) => {
            let config = s.running().map_err(|e| e.to_string())?;
            let r = report(app, Some(s), &config, &kea)?;
            if let (Some(mine), Some(_)) = (r.version, theirs.version.filter(|t| r.version > Some(*t))) {
                let v = s.version(mine.0).map_err(|e| e.to_string())?;
                version = Some(serde_json::to_value(v).map_err(|e| e.to_string())?);
            }
            r
        }
    };
    drop(store);
    let shared = (report.accounts > theirs.accounts).then(|| lock(&app.accounts).shared().map_err(|e| e.to_string()));
    let leases = (report.active && !kea.is_empty() && report.leases != theirs.leases).then_some(kea);
    let acme = Some(proxy::acme_store()).filter(|a| report.active && !a.is_empty() && hex(&hash(a)) != theirs.acme);
    let blocks = lock(&app.accounts).blocks(now()).map_err(|e| e.to_string())?;
    let blocks = Some(blocks).filter(|b| report.active && hash_blocks(b) != theirs.blocks);
    let lists = (report.active && report.lists != theirs.lists).then(|| lists::export(lists::DIR.as_ref()));
    Ok(Answer { report, version, accounts: shared.transpose()?, leases, acme, blocks, lists })
}

/// A code with which another firewall can join for some minutes.
pub fn new_code<A: Apply>(app: &App<A>) -> Result<String, String> {
    let config = lock(&app.store).running().map_err(|e| e.to_string())?;
    if config.ha.link.is_none() {
        return Err("commit the settings for high availability first".into());
    }
    let secret = random_text();
    lock(&app.pair).offer = Some((hash(&secret), now() + CODE_SECONDS));
    Ok(format!("{secret}-{}", hex(&own_fingerprint(&app.data)?[..PIN])))
}

fn own_fingerprint(data: &Path) -> Result<Vec<u8>, String> {
    let path = data.join("tls-cert.pem");
    tls::fingerprint(&std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?)
}

/// Asks to become the other half of a pair.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    secret: String,
    fingerprint: Vec<u8>,
    release: String,
}

#[derive(Serialize, Deserialize)]
pub struct Accepted {
    key: String,
    node: u8,
    version: Value,
    accounts: Shared,
}

/// Lets another firewall join. It replaces one that joined before.
pub fn accept<A: Apply>(app: &App<A>, r: &Request) -> Result<Accepted, String> {
    let own = release::running();
    let mut pair = lock(&app.pair);
    if !pair.offer.is_some_and(|(h, until)| h == hash(&r.secret) && until > now()) {
        return Err("the code is wrong or too old".into());
    }
    if r.release != own {
        return Err(format!("both firewalls need the same release, this one has {own}"));
    }
    pair.offer = None;
    drop(pair);
    let store = lock(&app.store);
    let Some((number, _)) = store.settled().map_err(|e| e.to_string())? else {
        return Err("the last commit is still waiting for confirmation".into());
    };
    let version = store.version(number).map_err(|e| e.to_string())?;
    let mut accounts = lock(&app.accounts);
    let result = accounts.node().and_then(|node| {
        let key = PairKey { key: random_text(), fingerprint: r.fingerprint.clone() };
        accounts.set_pair(&key)?;
        Ok((key.key, 3 - node, accounts.shared()?))
    });
    let (key, node, shared) = result.map_err(|e| e.to_string())?;
    Ok(Accepted { key, node, version: serde_json::to_value(version).map_err(|e| e.to_string())?, accounts: shared })
}

/// Makes this firewall the other half of the one at `address`. Its own
/// configuration and accounts are replaced.
pub fn join<A: Apply>(app: &App<A>, address: SocketAddr, code: &str) -> Result<(), String> {
    let wrong = || "this is not a complete code".to_string();
    let (secret, pin) = code.trim().split_once('-').ok_or_else(wrong)?;
    let bytes = pin.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok());
    let pin = bytes.collect::<Option<Vec<u8>>>().filter(|p| p.len() == PIN).ok_or_else(wrong)?;
    let request = Request { secret: secret.into(), fingerprint: own_fingerprint(&app.data)?, release: release::running() };
    let (a, theirs): (Accepted, _) = ask(address, &tls::pinned(&pin)?, "accept", "", &request, Duration::from_secs(15))?;
    let version: Version = serde_json::from_value(a.version).map_err(|e| e.to_string())?;

    let mut store = lock(&app.store);
    let mut accounts = lock(&app.accounts);
    let old = accounts.node().map_err(|e| e.to_string())?;
    // Saved first: after a crash this must not start as the wrong half.
    accounts.set_node(a.node).map_err(|e| e.to_string())?;
    if let Err(e) = store.adopt(&version, Some(a.node)) {
        accounts.set_node(old).map_err(|e| e.to_string())?;
        return Err(e.to_string());
    }
    drop(store);
    let done = accounts.set_pair(&PairKey { key: a.key, fingerprint: theirs }).and_then(|()| accounts.replace(&a.accounts));
    done.map_err(|e| e.to_string())
}

/// Sends a question to the other firewall and returns its answer, and the
/// fingerprint of its certificate.
fn ask<T: DeserializeOwned>(
    to: SocketAddr,
    tls: &Arc<ClientConfig>,
    what: &str,
    key: &str,
    question: &impl Serialize,
    patience: Duration,
) -> Result<(T, Vec<u8>), String> {
    let text = |e: std::io::Error| format!("{to}: {e}");
    let tcp = TcpStream::connect_timeout(&to, patience.min(Duration::from_secs(5))).map_err(text)?;
    tcp.set_read_timeout(Some(patience)).and_then(|()| tcp.set_write_timeout(Some(patience))).map_err(text)?;
    let name = ServerName::try_from("phoenix").map_err(|e| e.to_string())?;
    let session = ClientConnection::new(tls.clone(), name).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(session, tcp);

    let body = serde_json::to_vec(question).map_err(|e| e.to_string())?;
    let head = format!(
        "POST /api/v1/ha/{what} HTTP/1.1\r\nHost: phoenix\r\nConnection: close\r\nContent-Type: application/json\r\n\
         Authorization: Bearer {key}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(&[head.as_bytes(), &body].concat()).and_then(|()| s.flush()).map_err(text)?;
    let certificate = s.conn.peer_certificates().and_then(|c| c.first()).map(|c| Sha256::digest(c).to_vec()).unwrap_or_default();

    let mut s = BufReader::new(s);
    let mut line = || {
        let mut l = String::new();
        (&mut s).take(16 << 10).read_line(&mut l).map_err(text)?;
        Ok::<_, String>(l.trim_end().to_ascii_lowercase())
    };
    let good = line()?.split(' ').nth(1) == Some("200");
    let mut length = 0;
    loop {
        match line()? {
            l if l.is_empty() => break,
            l => length = l.strip_prefix("content-length:").and_then(|n| n.trim().parse().ok()).unwrap_or(length),
        }
    }
    if length > MAX_ANSWER {
        return Err(format!("{to}: the answer is too long"));
    }
    let mut body = vec![0; length as usize];
    s.read_exact(&mut body).map_err(text)?;
    if !good {
        let e: Value = serde_json::from_slice(&body).unwrap_or_default();
        return Err(e["error"].as_str().unwrap_or("the other firewall refused").into());
    }
    Ok((serde_json::from_slice(&body).map_err(|e| format!("{to}: {e}"))?, certificate))
}

/// What [`step`] remembers from one second to the next.
pub struct Memory {
    changes: u64,
    config: Config,
    tls: Option<(Vec<u8>, Arc<ClientConfig>)>,
    /// A version that does not work here, and when it failed.
    failed: Option<((u32, u64), u64)>,
}

impl Memory {
    pub fn new(config: Config) -> Self {
        Memory { changes: 0, config, tls: None, failed: None }
    }
}

/// Compares notes with the other firewall. Call this every second.
pub fn step<A: Apply>(app: &App<A>, m: &mut Memory) -> Result<(), String> {
    let mut store = lock(&app.store);
    let changes = store.changes();
    if changes != m.changes {
        m.config = store.running().map_err(|e| e.to_string())?;
        m.changes = changes;
    }
    let configured = m.config.ha.link.is_some();
    let kea = if configured { leases_of_kea() } else { String::new() };
    let mine = report(app, Some(&mut store), &m.config, &kea)?;
    drop(store);
    let key = lock(&app.accounts).pair().map_err(|e| e.to_string())?;
    let update = |peer: Option<Peer>| {
        let s = &mut lock(&app.pair).status;
        (s.configured, s.paired, s.report) = (configured, key.is_some(), mine.clone());
        if peer.is_some() || !configured {
            s.peer = peer;
        }
        if !configured {
            s.error = None;
        }
    };
    let Some(key) = key.as_ref().filter(|_| configured) else {
        update(None);
        return Ok(());
    };
    let tls = match &m.tls {
        Some((f, t)) if *f == key.fingerprint => t.clone(),
        _ => m.tls.insert((key.fingerprint.clone(), tls::pinned(&key.fingerprint)?)).1.clone(),
    };

    // The link first, and then ways around it.
    let local = m.config.local(mine.node);
    let link = local.ha_link().and_then(|i| i.second_address).map(|a| a.addr);
    let others = local.interfaces.iter().filter_map(|i| i.second_address).map(|a| a.addr).filter(|a| Some(*a) != link);
    let file = app.data.join("peer-addresses");
    let last = last_addresses(&file);
    let mut got = None;
    for to in link.into_iter().chain(others).chain(last.iter().copied()).collect::<Vec<Ipv4Addr>>() {
        if let Ok((a, _)) = ask::<Answer>((to, 443).into(), &tls, "sync", &key.key, &mine, Duration::from_secs(1)) {
            got = Some((a, Some(to) == link));
            break;
        }
    }
    if let Some((a, _)) = got.as_ref().filter(|(a, _)| a.report.addresses != last && !a.report.addresses.is_empty()) {
        let text = serde_json::to_string(&a.report.addresses).map_err(|e| e.to_string())?;
        lists::write(&file, &text).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    let theirs = got.as_ref().map(|(a, on_link)| Peer { report: a.report.clone(), seen: now(), on_link: *on_link });
    // Silence on the link looks like a failure to keepalived, but the other
    // firewall works. If both became active already, the second one yields.
    let hold = theirs.as_ref().is_some_and(|p| !p.on_link && p.report.active && (!mine.active || mine.node == 2));
    ha::hold(ha::DIR.as_ref(), hold)?;
    update(theirs);
    match got {
        Some((a, _)) => take(app, m, a, &mine),
        None => Ok(()),
    }
}

/// Uses what the other firewall sent.
fn take<A: Apply>(app: &App<A>, m: &mut Memory, a: Answer, mine: &Report) -> Result<(), String> {
    let from = &a.report.hostname;
    if let Some(shared) = &a.accounts {
        lock(&app.accounts).replace(shared).map_err(|e| e.to_string())?;
    }
    if let Some(text) = a.leases.as_ref().filter(|_| !mine.active) {
        lock(&app.store).system().import_leases(text)?;
    }
    if let Some(text) = a.acme.as_ref().filter(|_| !mine.active) {
        lock(&app.store).system().import_acme(text)?;
    }
    if let Some(all) = a.blocks.as_ref().filter(|_| !mine.active) {
        lock(&app.accounts).replace_blocks(all).map_err(|e| e.to_string())?;
    }
    if let Some(all) = a.lists.as_ref().filter(|_| !mine.active) {
        lists::import(lists::DIR.as_ref(), all).map_err(|e| format!("address lists: {e}"))?;
    }
    let id = a.report.version.unwrap_or_default();
    let Some(v) = a.version.filter(|_| m.failed.is_none_or(|(old, at)| old != id || at + RETRY <= now())) else {
        if mine.version >= a.report.version {
            m.failed = None;
            lock(&app.pair).status.error = None;
        }
        return Ok(());
    };
    let result = serde_json::from_value::<Version>(v)
        .map_err(|e| e.to_string())
        .and_then(|v| Ok((v.meta.number, lock(&app.store).adopt(&v, None).map_err(|e| e.to_string())?)));
    let (severity, action, detail) = match &result {
        Ok((n, edits)) => {
            let lost = if *edits { ", edits without a commit were dropped" } else { "" };
            (Severity::Notice, "configuration copied", format!("version {n} from {from}{lost}"))
        }
        Err(e) => (Severity::Warning, "copying configuration failed", format!("version {} from {from}: {e}", id.0)),
    };
    let first = m.failed.is_none_or(|(old, _)| old != id);
    m.failed = result.is_err().then(|| (id, now()));
    lock(&app.pair).status.error = result.err();
    if first {
        lock(&app.accounts).event(severity, action, &detail).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw1",
            "ha": {"link": "eth3", "second_hostname": "fw2"},
            "interfaces": [{"name": "eth3", "mode": "static", "address": "169.254.7.1/30", "second_address": "169.254.7.2/30"}]
        }))
        .unwrap()
    }

    fn standby() -> Status {
        let peer = Report { hostname: "fw2".into(), active: true, ..Report::default() };
        Status { configured: true, paired: true, peer: Some(Peer { report: peer, seen: now(), on_link: true }), ..Status::default() }
    }

    #[test]
    fn who_takes_changes() {
        let mut s = standby();
        assert_eq!(s.changes_belong_to(), Some("fw2"));
        assert_eq!(s.troubles(), Vec::<String>::new());
        s.report.active = true;
        assert_eq!(s.changes_belong_to(), None);
        s = standby();
        s.peer.as_mut().unwrap().seen -= GONE;
        assert_eq!(s.changes_belong_to(), None, "it may be dead");
        assert_eq!(s.troubles(), ["the other firewall cannot be reached"]);
    }

    #[test]
    fn a_working_pair_stays_together() {
        let (s, old) = (standby(), config());
        let mut new = old.clone();
        new.hostname = "other".parse().unwrap();
        assert!(s.may_commit(&old, &new).is_ok());
        new.interfaces[0].mtu = Some(9000);
        assert!(s.may_commit(&old, &new).is_err());
        assert!(s.may_commit(&old, &Config::empty("fw".parse().unwrap())).is_err());
        assert!(Status::default().may_commit(&Config::empty("fw".parse().unwrap()), &old).is_ok(), "turning it on");
    }
}
