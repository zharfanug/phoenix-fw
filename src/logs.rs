//! Traffic log: one row for each session that a rule logs.
//!
//! The kernel reports a session when its first packet meets a rule (NFLOG) and
//! when it ends (conntrack). Both carry the conntrack id, which joins them.

use crate::{
    model::*,
    netlink::{ask, attributes, be16, be32, be64, messages, open_socket},
    nft::LOG_GROUP,
    store::now,
    syslog::{Forwarder, Severity},
};
use netlink_sys::Socket;
use rusqlite::{Connection, OpenFlags, params, params_from_iter, types::Value as Sql};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs, io,
    net::Ipv4Addr,
    path::Path,
    sync::{
        Arc,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};

/// The oldest sessions are deleted when the database gets larger.
const MAX_BYTES: u64 = 2 << 30;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Tuple {
    pub src: u32,
    pub dst: u32,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

/// A conntrack entry. `reply` shows the addresses after translation.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Flow {
    pub id: u32,
    pub orig: Tuple,
    pub reply: Tuple,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, PartialEq)]
enum Event {
    Start {
        prefix: String,
        input: u32,
        output: u32,
        flow: Flow,
    },
    End(Flow),
    /// What the session with this conntrack id is.
    App {
        id: u32,
        app: String,
        host: Option<String>,
    },
}

const ULOG_PACKET: u16 = 0x400;
const ULOG_CONFIG: u16 = 0x401;
const CT_DELETE: u16 = 0x102;
const CONNTRACK_DESTROY_GROUP: u32 = 3;

fn tuple(b: &[u8]) -> Tuple {
    let mut t = Tuple::default();
    for (group, body) in attributes(b) {
        for (kind, v) in attributes(body) {
            match (group, kind) {
                (1, 1) => t.src = be32(v),
                (1, 2) => t.dst = be32(v),
                (2, 1) => t.proto = v.first().copied().unwrap_or(0),
                (2, 2) => t.sport = be16(v),
                (2, 3) => t.dport = be16(v),
                _ => {}
            }
        }
    }
    t
}

pub(crate) fn flow(b: &[u8]) -> Flow {
    let mut f = Flow::default();
    let bytes = |b| attributes(b).find(|(k, _)| *k == 2).map_or(0, |(_, v)| be64(v));
    for (kind, v) in attributes(b) {
        match kind {
            1 => f.orig = tuple(v),
            2 => f.reply = tuple(v),
            9 => f.sent = bytes(v),
            10 => f.received = bytes(v),
            12 => f.id = be32(v),
            _ => {}
        }
    }
    f
}

fn event(kind: u16, body: &[u8]) -> Option<Event> {
    let body = body.get(4..)?; // address family, version, group
    match kind {
        CT_DELETE => Some(Event::End(flow(body))),
        ULOG_PACKET => {
            let (mut prefix, mut input, mut output, mut ct) = (String::new(), 0, 0, Flow::default());
            for (kind, v) in attributes(body) {
                match kind {
                    4 => input = be32(v),
                    5 => output = be32(v),
                    10 => prefix = String::from_utf8_lossy(v).trim_end_matches('\0').into(),
                    18 => ct = flow(v),
                    _ => {}
                }
            }
            Some(Event::Start { prefix, input, output, flow: ct })
        }
        _ => None,
    }
}

// ---- Sockets ----

fn session_ends() -> io::Result<Socket> {
    let s = open_socket()?;
    s.add_membership(CONNTRACK_DESTROY_GROUP)?;
    Ok(s)
}

fn session_starts() -> io::Result<Socket> {
    let s = open_socket()?;
    // Take the group, no packet contents, deliver after 0.1 s at the latest,
    // and add the conntrack entry.
    let settings: [(u16, &[u8]); 4] = [(1, &[1]), (2, &[0, 0, 0, 0, 1, 0]), (4, &[0, 0, 0, 10]), (6, &[0, 4])];
    for setting in settings {
        ask(&s, ULOG_CONFIG, LOG_GROUP, &[setting])?;
    }
    Ok(s)
}

/// Reads events for ever, and opens the socket again after an error.
fn read_events(name: &str, open: fn() -> io::Result<Socket>, to: &SyncSender<Event>) {
    loop {
        let result = open().and_then(|s| {
            loop {
                match s.recv_from_full() {
                    Ok((b, _)) => {
                        for e in messages(&b).filter_map(|(k, body)| event(k, body)) {
                            if to.send(e).is_err() {
                                return Ok(());
                            }
                        }
                    }
                    // The kernel had more events than fit. They are lost, the
                    // socket still works.
                    Err(e) if e.raw_os_error() == Some(105) => eprintln!("traffic log: some {name} were lost"),
                    Err(e) => return Err(e),
                }
            }
        });
        match result {
            Ok(()) => return,
            Err(e) => eprintln!("traffic log: reading {name}: {e}"),
        }
        thread::sleep(Duration::from_secs(5));
    }
}

// ---- Database ----

/// Names at the time of a session, since rules and zones can change later.
#[derive(Default)]
pub struct Names {
    rules: HashMap<String, String>,
    zones: HashMap<String, String>,
}

impl Names {
    pub fn new(c: &Config) -> Self {
        let zone = |id: &Id| c.zones.iter().find(|z| z.id == *id).map(|z| z.name.to_string());
        Names {
            rules: c.policy.iter().map(|r| (r.id.to_string(), r.name.to_string())).collect(),
            zones: c.ports().filter_map(|i| Some((i.name.to_string(), zone(i.zone?)?))).collect(),
        }
    }
}

pub(crate) fn open(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    // ct is the conntrack id while a session is open, then 0. Addresses are
    // numbers, so networks can be searched as ranges.
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS boot (id TEXT NOT NULL) STRICT;
         CREATE TABLE IF NOT EXISTS session (
             id INTEGER PRIMARY KEY, ct INTEGER NOT NULL, start INTEGER NOT NULL, end INTEGER,
             action TEXT NOT NULL, rule TEXT NOT NULL, from_zone TEXT NOT NULL, to_zone TEXT NOT NULL,
             proto INTEGER NOT NULL, src INTEGER NOT NULL, sport INTEGER NOT NULL, dst INTEGER NOT NULL, dport INTEGER NOT NULL,
             nat_src INTEGER, nat_sport INTEGER, nat_dst INTEGER, nat_dport INTEGER,
             sent INTEGER NOT NULL DEFAULT 0, received INTEGER NOT NULL DEFAULT 0, app TEXT, host TEXT) STRICT;
         CREATE INDEX IF NOT EXISTS open_session ON session (ct) WHERE ct <> 0;",
    )?;
    // Logs of older releases have no applications.
    for column in ["app", "host"] {
        if db.query_row("SELECT count(*) FROM pragma_table_info('session') WHERE name = ?1", [column], |r| r.get::<_, u32>(0))? == 0 {
            db.execute_batch(&format!("ALTER TABLE session ADD COLUMN {column} TEXT"))?;
        }
    }
    // Sessions do not survive a reboot, and their ids are used again.
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    if db.query_row("SELECT count(*) FROM boot WHERE id = ?1", [&boot], |r| r.get::<_, u32>(0))? == 0 {
        db.execute_batch("UPDATE session SET ct = 0 WHERE ct <> 0; DELETE FROM boot;")?;
        db.execute("INSERT INTO boot VALUES (?1)", [&boot])?;
    }
    Ok(db)
}

/// Interface names by kernel index.
fn interfaces() -> HashMap<u32, String> {
    let index = |e: &fs::DirEntry| fs::read_to_string(e.path().join("ifindex")).ok()?.trim().parse().ok();
    let list = fs::read_dir("/sys/class/net").into_iter().flatten().flatten();
    list.filter_map(|e| Some((index(&e)?, e.file_name().to_string_lossy().into_owned()))).collect()
}

impl Flow {
    /// Source and destination after translation, where they differ.
    pub fn translated(&self) -> [Option<u32>; 4] {
        let pair =
            |new: (u32, u16), old: (u32, u16)| if new == old || new.0 == 0 { [None, None] } else { [Some(new.0), Some(new.1.into())] };
        let [a, b] = pair((self.reply.dst, self.reply.dport), (self.orig.src, self.orig.sport));
        let [c, d] = pair((self.reply.src, self.reply.sport), (self.orig.dst, self.orig.dport));
        [a, b, c, d]
    }
}

/// Applications by conntrack id, until the rule reports the session. With the
/// time, since not every rule does.
type Apps = HashMap<u32, (u64, String, Option<String>)>;

/// Returns the ids of the sessions that are now over.
fn write(db: &mut Connection, events: &[Event], apps: &mut Apps, names: &Names, nics: &HashMap<u32, String>) -> rusqlite::Result<Vec<u64>> {
    let time = now();
    let mut over = Vec::new();
    let t = db.transaction()?;
    {
        let mut start = t.prepare_cached(
            "INSERT INTO session (ct, start, end, action, rule, from_zone, to_zone, proto, src, sport, dst, dport, nat_src, nat_sport, nat_dst, nat_dport, app, host)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        let mut end = t.prepare_cached(
            "UPDATE session SET ct = 0, end = ?2, sent = ?3, received = ?4, nat_src = ?5, nat_sport = ?6, nat_dst = ?7, nat_dport = ?8
             WHERE ct = ?1 AND src = ?9 AND sport = ?10 RETURNING id",
        )?;
        for e in events {
            match e {
                Event::Start { prefix, input, output, flow: f } => {
                    let (action, id) = prefix.split_once(':').unwrap_or((prefix, ""));
                    let rule = names.rules.get(id).map_or(id, String::as_str);
                    let zone = |n: &u32| nics.get(n).map_or("", |nic| names.zones.get(nic).unwrap_or(nic));
                    let (o, [a, b, c, d]) = (&f.orig, f.translated());
                    let (app, host) = apps.remove(&f.id).map_or((None, None), |(_, app, host)| (Some(app), host));
                    let open = action == "allow";
                    let (ct, ended) = if open { (f.id, None) } else { (0, Some(time)) };
                    start.execute(params![
                        ct,
                        time,
                        ended,
                        action,
                        rule,
                        zone(input),
                        zone(output),
                        o.proto,
                        o.src,
                        o.sport,
                        o.dst,
                        o.dport,
                        a,
                        b,
                        c,
                        d,
                        app,
                        host
                    ])?;
                    if !open {
                        over.push(t.last_insert_rowid().unsigned_abs());
                    }
                }
                Event::End(f) if f.id != 0 => {
                    let [a, b, c, d] = f.translated();
                    let values = params![f.id, time, f.sent, f.received, a, b, c, d, f.orig.src, f.orig.sport];
                    let ids = end.query_map(values, |r| r.get(0))?;
                    over.extend(ids.collect::<rusqlite::Result<Vec<u64>>>()?);
                }
                Event::End(_) => {}
                Event::App { id, app, host } => {
                    apps.insert(*id, (time, app.clone(), host.clone()));
                }
            }
        }
    }
    t.commit()?;
    apps.retain(|_, (since, ..)| *since + 10 > time);
    Ok(over)
}

/// Deletes the oldest twentieth when the database is too large. The file keeps
/// its size and the space is used again.
pub(crate) fn prune(db: &Connection, table: &str, max: u64) -> rusqlite::Result<()> {
    let used = "SELECT (page_count - freelist_count) * page_size FROM pragma_page_count, pragma_freelist_count, pragma_page_size";
    if db.query_row(used, [], |r| r.get::<_, u64>(0))? > max {
        db.execute(&format!("DELETE FROM {table} WHERE id <= (SELECT min(id) + (max(id) - min(id)) / 20 FROM {table})"), [])?;
    }
    Ok(())
}

/// Tells the log which application a session has.
#[derive(Clone)]
pub struct AppLog(SyncSender<Event>);

impl AppLog {
    /// Must come before the rule sees the session. Never waits.
    pub fn add(&self, id: u32, app: &str, host: Option<&str>) {
        let _ = self.0.try_send(Event::App { id, app: app.into(), host: host.map(Into::into) });
    }
}

/// Collects sessions in the background. `names` returns new names after a commit.
pub fn collect(path: &Path, syslog: Arc<Forwarder>, names: impl FnMut() -> Option<Names> + Send + 'static) -> rusqlite::Result<AppLog> {
    let db = open(path)?;
    let (tx, rx) = sync_channel(100_000);
    let (ends, apps) = (tx.clone(), AppLog(tx.clone()));
    thread::spawn(move || read_events("session starts", session_starts, &tx));
    thread::spawn(move || read_events("session ends", session_ends, &ends));
    thread::spawn(move || write_events(db, &rx, &syslog, names));
    Ok(apps)
}

fn write_events(mut db: Connection, from: &Receiver<Event>, syslog: &Forwarder, mut new_names: impl FnMut() -> Option<Names>) {
    let (mut names, mut apps) = (Names::default(), Apps::new());
    loop {
        let first = match from.recv_timeout(Duration::from_secs(1)) {
            Ok(e) => e,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Many sessions share one write to disk.
        thread::sleep(Duration::from_millis(300));
        let batch: Vec<_> = std::iter::once(first).chain(from.try_iter().take(50_000)).collect();
        names = new_names().unwrap_or(names);
        match write(&mut db, &batch, &mut apps, &names, &interfaces()) {
            Ok(over) if syslog.wants_traffic() => forward(&db, &over, syslog),
            Ok(_) => {}
            Err(e) => eprintln!("traffic log: {} events were not saved: {e}", batch.len()),
        }
        if let Err(e) = prune(&db, "session", MAX_BYTES) {
            eprintln!("traffic log: old sessions were not deleted: {e}");
        }
    }
}

fn forward(db: &Connection, ids: &[u64], syslog: &Forwarder) {
    for id in ids {
        match db.prepare_cached(&format!("{SELECT} WHERE id = ?1")).and_then(|mut q| q.query_one([id], session)) {
            Ok(s) => syslog.send("traffic", Severity::Info, &s),
            Err(e) => eprintln!("traffic log: a session was not sent to syslog: {e}"),
        }
    }
}

// ---- Search ----

/// Every given field must match.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filter {
    /// Addresses, networks and ranges with commas between them, before or
    /// after translation.
    pub source: Option<String>,
    pub destination: Option<String>,
    /// Destination ports, such as `80,8000-8080`.
    pub port: Option<Ports>,
    pub protocol: Option<String>,
    /// Application or protocol.
    pub app: Option<String>,
    /// Part of the host name.
    pub host: Option<String>,
    pub action: Option<String>,
    pub rule: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// Seconds since 1970.
    pub since: Option<u64>,
    pub until: Option<u64>,
    /// Only sessions older than this id, for the next page.
    pub before: Option<u64>,
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct Session {
    pub id: u64,
    pub start: u64,
    /// Missing while the session is open.
    pub end: Option<u64>,
    pub open: bool,
    pub action: String,
    pub rule: String,
    pub from: String,
    pub to: String,
    pub protocol: String,
    /// Missing if no rule asked for it.
    pub app: Option<String>,
    pub host: Option<String>,
    pub source: Ipv4Addr,
    pub source_port: u16,
    pub destination: Ipv4Addr,
    pub destination_port: u16,
    pub nat_source: Option<Ipv4Addr>,
    pub nat_source_port: Option<u16>,
    pub nat_destination: Option<Ipv4Addr>,
    pub nat_destination_port: Option<u16>,
    pub sent: u64,
    pub received: u64,
}

/// One part of a filter for addresses.
pub(crate) fn range(text: &str) -> Result<Range, String> {
    if text.contains('-') {
        return text.parse();
    }
    let net: Cidr = if text.contains('/') { text.parse() } else { format!("{text}/32").parse() }?;
    Ok(net.range())
}

pub(crate) const PROTOCOLS: [(u8, &str); 4] = [(1, "icmp"), (6, "tcp"), (17, "udp"), (47, "gre")];

/// The most parts of one filter. A search looks at each for every session.
const MAX_PARTS: usize = 200;

/// What follows `WHERE`, and its values.
pub(crate) fn condition(f: &Filter) -> Result<(String, Vec<Sql>), String> {
    let (mut sql, mut values) = (vec!["1".to_string()], Vec::<Sql>::new());
    for (col, text) in [("src", &f.source), ("dst", &f.destination)] {
        let Some(text) = text else { continue };
        let ranges = text.split(',').map(|t| range(t.trim())).collect::<Result<Vec<_>, _>>()?;
        if ranges.len() > MAX_PARTS {
            return Err(format!("more than {MAX_PARTS} addresses"));
        }
        let mut parts = Vec::new();
        for range in merge_ranges(ranges) {
            values.extend([range.first, range.last].map(|a| Sql::from(i64::from(u32::from(a)))));
            let n = values.len();
            parts.push(format!("{col} BETWEEN ?{0} AND ?{1} OR nat_{col} BETWEEN ?{0} AND ?{1}", n - 1, n));
        }
        sql.push(format!("({})", parts.join(" OR ")));
    }
    if let Some(ports) = &f.port {
        if ports.iter().count() > MAX_PARTS {
            return Err(format!("more than {MAX_PARTS} ports"));
        }
        let parts: Vec<_> = ports.iter().map(|(a, b)| format!("dport BETWEEN {a} AND {b}")).collect();
        sql.push(format!("({})", parts.join(" OR ")));
    }
    let proto = match f.protocol.as_deref() {
        None => None,
        Some(p) => {
            let known = PROTOCOLS.iter().find(|(_, n)| n.eq_ignore_ascii_case(p)).map(|(k, _)| *k);
            Some(known.or_else(|| p.parse().ok()).ok_or_else(|| format!("{p:?} is not a protocol"))?)
        }
    };
    let number = |n: u64| Sql::from(i64::try_from(n).unwrap_or(i64::MAX));
    for (test, v) in [
        ("proto =", proto.map(|p| number(p.into()))),
        ("app =", f.app.clone().map(Sql::from)),
        ("host LIKE '%' ||", f.host.as_ref().map(|h| Sql::from(h.to_ascii_lowercase().replace(['%', '_'], "") + "%"))),
        ("action =", f.action.clone().map(Sql::from)),
        ("rule =", f.rule.clone().map(Sql::from)),
        ("from_zone =", f.from.clone().map(Sql::from)),
        ("to_zone =", f.to.clone().map(Sql::from)),
        ("start >=", f.since.map(number)),
        ("start <=", f.until.map(number)),
        ("id <", f.before.map(number)),
    ] {
        if let Some(v) = v {
            values.push(v);
            sql.push(format!("{test} ?{}", values.len()));
        }
    }
    Ok((sql.join(" AND "), values))
}

const SELECT: &str = "SELECT id, start, end, ct <> 0, action, rule, from_zone, to_zone, proto, src, sport, dst, dport,
    nat_src, nat_sport, nat_dst, nat_dport, sent, received, app, host FROM session";

/// Reads one row of [`SELECT`].
fn session(r: &rusqlite::Row) -> rusqlite::Result<Session> {
    let ip = |n| Ok::<_, rusqlite::Error>(r.get::<_, Option<u32>>(n)?.map(Ipv4Addr::from));
    let proto: u8 = r.get(8)?;
    Ok(Session {
        id: r.get(0)?,
        start: r.get(1)?,
        end: r.get(2)?,
        open: r.get(3)?,
        action: r.get(4)?,
        rule: r.get(5)?,
        from: r.get(6)?,
        to: r.get(7)?,
        protocol: PROTOCOLS.iter().find(|(k, _)| *k == proto).map_or(proto.to_string(), |(_, n)| n.to_string()),
        app: r.get(19)?,
        host: r.get(20)?,
        source: r.get::<_, u32>(9)?.into(),
        source_port: r.get(10)?,
        destination: r.get::<_, u32>(11)?.into(),
        destination_port: r.get(12)?,
        nat_source: ip(13)?,
        nat_source_port: r.get(14)?,
        nat_destination: ip(15)?,
        nat_destination_port: r.get(16)?,
        sent: r.get(17)?,
        received: r.get(18)?,
    })
}

pub(crate) fn reader(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(5))?;
    Ok(db)
}

/// The newest sessions first.
pub fn search(path: &Path, f: &Filter) -> Result<Vec<Session>, String> {
    let (condition, values) = condition(f)?;
    let read = || {
        let db = reader(path)?;
        let mut q = db.prepare(&format!("{SELECT} WHERE {condition} ORDER BY id DESC LIMIT {}", f.limit.unwrap_or(100).min(1000)))?;
        let rows = q.query_map(params_from_iter(values), session)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    };
    read().map_err(|e| format!("traffic log: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        s.parse::<Ipv4Addr>().unwrap().into()
    }

    fn start(prefix: &str, id: u32, src: &str) -> Event {
        let orig = Tuple { src: ip(src), dst: ip("192.0.2.1"), proto: 6, sport: 1000, dport: 443 };
        let reply = Tuple { src: orig.dst, dst: orig.src, proto: 6, sport: 443, dport: 1000 };
        Event::Start { prefix: prefix.into(), input: 0, output: 0, flow: Flow { id, orig, reply, ..Flow::default() } }
    }

    fn end(e: &Event) -> Event {
        let Event::Start { flow, .. } = e else { panic!() };
        let mut f = Flow { sent: 10, received: u64::from(u32::MAX) + 1, ..*flow };
        f.reply.dst = ip("198.51.100.7");
        Event::End(f)
    }

    #[test]
    fn sessions_and_search() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("logs.db");
        let mut db = open(&path).unwrap();
        let names = Names { rules: [("r1".into(), "Web".into())].into(), ..Names::default() };
        let mut apps = Apps::from([(7, (now(), "youtube".into(), Some("www.youtube.com".into())))]);
        let events = [start("allow:r1", 7, "10.0.0.5"), start("deny:default", 8, "10.0.9.9"), start("allow:gone", 9, "10.1.0.1")];
        assert_eq!(write(&mut db, &events, &mut apps, &names, &HashMap::new()).unwrap(), [2], "a blocked session is over at once");
        assert_eq!(write(&mut db, &[end(&events[0]), end(&events[1])], &mut Apps::new(), &names, &HashMap::new()).unwrap(), [1]);

        let find = |f: Filter| search(&path, &f).unwrap().into_iter().map(|s| s.rule).collect::<Vec<_>>();
        let some = |s: &str| Some(s.to_string());
        assert_eq!(find(Filter::default()), ["gone", "default", "Web"]);
        assert_eq!(find(Filter { source: some("10.0.0.0/16"), ..Filter::default() }), ["default", "Web"]);
        assert_eq!(find(Filter { source: some("198.51.100.7"), ..Filter::default() }), ["Web"], "translated address");
        assert_eq!(find(Filter { source: some("0.0.0.0/0"), port: "400-500".parse().ok(), limit: Some(1), ..Filter::default() }), ["gone"]);
        assert_eq!(find(Filter { action: some("deny"), protocol: some("TCP"), ..Filter::default() }), ["default"]);
        assert_eq!(find(Filter { before: Some(2), ..Filter::default() }), ["Web"]);
        assert_eq!(find(Filter { app: some("youtube"), ..Filter::default() }), ["Web"]);
        assert_eq!(find(Filter { host: some("Tube.com"), ..Filter::default() }), ["Web"]);
        assert!(find(Filter { host: some("you_tube"), ..Filter::default() }).len() == 1, "no pattern");
        assert!(find(Filter { port: "1".parse().ok(), ..Filter::default() }).is_empty());
        assert_eq!(find(Filter { source: some("10.0.0.5, 10.1.0.0-10.1.0.9"), ..Filter::default() }), ["gone", "Web"]);
        assert!(search(&path, &Filter { source: some("x"), ..Filter::default() }).is_err());

        let all = search(&path, &Filter::default()).unwrap();
        assert_eq!((all[2].open, all[2].sent, all[2].received), (false, 10, u64::from(u32::MAX) + 1));
        assert_eq!((all[0].open, all[0].end), (true, None));
        assert!(all[1].end.is_some(), "a blocked session is over at once");
    }

    #[test]
    fn oldest_go_first() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("logs.db");
        let mut db = open(&path).unwrap();
        let events: Vec<_> = (0..1000).map(|_| start("deny:default", 1, "10.0.0.1")).collect();
        write(&mut db, &events, &mut Apps::new(), &Names::default(), &HashMap::new()).unwrap();
        prune(&db, "session", u64::MAX).unwrap();
        let count = |db: &Connection| db.query_row("SELECT count(*), min(id) FROM session", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(count(&db), (1000, 1));
        prune(&db, "session", 1).unwrap();
        assert_eq!(count(&db), (950, 51));
    }

    #[test]
    fn damaged_messages_end_quietly() {
        for b in [&[][..], &[1], &[0; 16], &[255; 40], &[20, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 1]] {
            for (k, body) in messages(b) {
                event(k, body);
            }
        }
        assert_eq!(messages(&[0; 16]).count(), 0, "no endless loop");
    }
}
