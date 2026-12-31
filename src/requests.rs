//! Log of requests to web sites. Traefik writes a file, which is read into a
//! database that can be searched.

use crate::{
    model::{Cidr, Config},
    syslog::{Forwarder, Severity},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    thread,
    time::Duration,
};

pub const FILE: &str = "/var/log/phoenix-traefik/access.log";
/// The file is replaced when it gets larger.
const MAX_FILE: u64 = 50 << 20;
/// The oldest requests are deleted when the database gets larger.
const MAX_DATABASE: u64 = 1 << 30;
/// How much is read at once.
const CHUNK: u64 = 4 << 20;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Entry {
    pub id: u64,
    pub time: u64,
    pub client: Ipv4Addr,
    /// Empty if no site matched.
    pub site: String,
    pub method: String,
    pub host: String,
    /// Without what follows a question mark, which can be secret.
    pub path: String,
    pub status: u16,
    /// Bytes of the answer.
    pub size: u64,
    pub milliseconds: u64,
    pub agent: String,
    /// The server that answered. Empty if the firewall did.
    pub server: String,
}

/// Days since 1970 and the time of day, from `2026-12-31T00:35:00.12Z`.
fn time(text: &str) -> Option<u64> {
    let n = |at: usize, len: usize| text.get(at..at + len)?.parse::<u64>().ok();
    let days = crate::tls::days(n(0, 4)?, n(5, 2)?, n(8, 2)?)?;
    Some(((days * 24 + n(11, 2)?) * 60 + n(14, 2)?) * 60 + n(17, 2)?)
}

/// One line of the file. `None` if it is damaged or not from IPv4.
fn parse(line: &str, sites: &[(String, String)]) -> Option<Entry> {
    let v: Value = serde_json::from_str(line).ok()?;
    let text = |k: &str, max: usize| v[k].as_str().unwrap_or_default().chars().take(max).collect::<String>();
    let id = text("RouterName", 100);
    let id = id.split('@').next().unwrap_or_default();
    // A site has a second router that leads from http to https.
    let id = id.strip_suffix(crate::proxy::REDIRECT).unwrap_or(id);
    Some(Entry {
        id: 0,
        time: time(v["StartUTC"].as_str()?)?,
        client: v["ClientHost"].as_str()?.parse().ok()?,
        site: sites.iter().find(|(i, _)| i == id).map_or(id, |(_, name)| name).to_string(),
        method: text("RequestMethod", 20),
        host: text("RequestHost", 253),
        path: text("RequestPath", 2000).split('?').next().unwrap_or_default().to_string(),
        status: v["DownstreamStatus"].as_u64()?.try_into().ok()?,
        size: v["DownstreamContentSize"].as_u64().unwrap_or(0),
        milliseconds: v["Duration"].as_u64().unwrap_or(0) / 1_000_000,
        agent: text("request_User-Agent", 300),
        server: text("ServiceAddr", 260),
    })
}

fn open(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS position (one INTEGER PRIMARY KEY CHECK (one = 1), inode INTEGER NOT NULL, at INTEGER NOT NULL) STRICT;
         CREATE TABLE IF NOT EXISTS request (
             id INTEGER PRIMARY KEY, time INTEGER NOT NULL, client INTEGER NOT NULL, site TEXT NOT NULL, method TEXT NOT NULL,
             host TEXT NOT NULL, path TEXT NOT NULL, status INTEGER NOT NULL, size INTEGER NOT NULL, ms INTEGER NOT NULL,
             agent TEXT NOT NULL, server TEXT NOT NULL) STRICT;",
    )?;
    Ok(db)
}

struct Reader {
    db: Connection,
    path: PathBuf,
    /// The file being read, also after it was renamed.
    file: Option<(File, u64)>,
}

impl Reader {
    fn new(database: &Path, path: &Path) -> rusqlite::Result<Self> {
        Ok(Reader { db: open(database)?, path: path.into(), file: None })
    }

    /// Opens the file where reading stopped before a restart.
    fn follow(&mut self) -> io::Result<()> {
        if self.file.is_none() {
            let mut f = match File::open(&self.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                f => f?,
            };
            let m = f.metadata()?;
            let known = self.db.query_row("SELECT at FROM position WHERE inode = ?1", [m.ino()], |r| r.get::<_, u64>(0)).optional();
            let at = known.map_err(io::Error::other)?.filter(|at| *at <= m.len()).unwrap_or(0);
            f.seek(SeekFrom::Start(at))?;
            self.file = Some((f, at));
        }
        Ok(())
    }

    /// Saves the next complete lines. Empty when there are none.
    fn step(&mut self, sites: &[(String, String)]) -> io::Result<Vec<Entry>> {
        self.follow()?;
        let Some((f, at)) = &mut self.file else { return Ok(vec![]) };
        let mut b = Vec::new();
        f.by_ref().take(CHUNK).read_to_end(&mut b)?;
        // The last line may not be complete yet. One that never ends is skipped.
        let end = match b.iter().rposition(|c| *c == b'\n') {
            Some(n) => n + 1,
            None if b.len() as u64 == CHUNK => b.len(),
            None => 0,
        };
        *at += end as u64;
        f.seek(SeekFrom::Start(*at))?;
        if end == 0 {
            return Ok(vec![]);
        }
        let mut new: Vec<_> = String::from_utf8_lossy(&b[..end]).lines().filter_map(|l| parse(l, sites)).collect();
        let position = (f.metadata()?.ino(), *at);
        save(&mut self.db, &mut new, position).map_err(io::Error::other)?;
        Ok(new)
    }
}

fn save(db: &mut Connection, new: &mut [Entry], (inode, at): (u64, u64)) -> rusqlite::Result<()> {
    let t = db.transaction()?;
    {
        let mut q = t.prepare_cached("INSERT INTO request VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)")?;
        for e in new {
            q.execute(params![
                e.time,
                e.client.to_bits(),
                e.site,
                e.method,
                e.host,
                e.path,
                e.status,
                e.size,
                e.milliseconds,
                e.agent,
                e.server
            ])?;
            e.id = t.last_insert_rowid().unsigned_abs();
        }
    }
    t.execute("INSERT OR REPLACE INTO position VALUES (1, ?1, ?2)", [inode, at])?;
    t.commit()?;
    crate::logs::prune(db, "request", MAX_DATABASE)
}

/// Reads for ever. `config` returns a new configuration after a commit.
pub fn collect(
    database: &Path,
    syslog: Arc<Forwarder>,
    mut config: impl FnMut() -> Option<Config> + Send + 'static,
) -> rusqlite::Result<()> {
    let mut r = Reader::new(database, FILE.as_ref())?;
    thread::spawn(move || {
        let mut sites = Vec::new();
        let mut last = None;
        loop {
            thread::sleep(Duration::from_secs(1));
            if let Some(c) = config() {
                sites = c.sites.iter().map(|s| (s.id.to_string(), s.name.to_string())).collect();
            }
            let error = round(&mut r, &sites, &syslog).err().map(|e| e.to_string());
            if let Some(e) = error.as_ref().filter(|_| error != last) {
                eprintln!("request log: {e}, trying again");
            }
            last = error;
        }
    });
    Ok(())
}

fn round(r: &mut Reader, sites: &[(String, String)], syslog: &Forwarder) -> io::Result<()> {
    loop {
        let new = r.step(sites)?;
        if syslog.wants_traffic() {
            new.iter().for_each(|e| syslog.send("request", Severity::Info, e));
        }
        if new.is_empty() {
            break;
        }
    }
    if r.file.as_ref().is_none_or(|(_, at)| *at <= MAX_FILE) {
        // It may be another file now, if someone else replaced it.
        let same = |(f, _): &(File, u64)| f.metadata().ok().map(|m| m.ino()) == std::fs::metadata(&r.path).ok().map(|m| m.ino());
        if r.file.as_ref().is_some_and(|f| !same(f)) && r.path.exists() {
            r.file = None;
        }
        return Ok(());
    }
    std::fs::rename(&r.path, r.path.with_extension("log.1"))?;
    // Traefik then opens a new file. When it does not run, the next start does.
    let _ = Command::new("systemctl").args(["kill", "-s", "USR1", "phoenix-traefik"]).output();
    thread::sleep(Duration::from_secs(1));
    while !r.step(sites)?.is_empty() {}
    r.file = None;
    Ok(())
}

/// Every given field must match.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filter {
    /// Address or network.
    pub client: Option<String>,
    pub site: Option<String>,
    /// Part of the host name.
    pub host: Option<String>,
    /// Part of the path.
    pub path: Option<String>,
    /// Such as `404`, or `4` for all from 400 to 499.
    pub status: Option<u16>,
    pub method: Option<String>,
    /// Seconds since 1970.
    pub since: Option<u64>,
    pub until: Option<u64>,
    /// Only requests older than this id, for the next page.
    pub before: Option<u64>,
    pub limit: Option<u32>,
}

/// Newest first.
pub fn search(database: &Path, f: &Filter) -> Result<Vec<Entry>, String> {
    let (mut sql, mut values) = (vec!["1".to_string()], Vec::<Sql>::new());
    let number = |n: u64| Sql::from(i64::try_from(n).unwrap_or(i64::MAX));
    let mut add = |test: &str, v: Option<Sql>| {
        if let Some(v) = v {
            values.push(v);
            sql.push(format!("{test} ?{}", values.len()));
        }
    };
    if let Some(text) = &f.client {
        let net: Cidr = if text.contains('/') { text.parse() } else { format!("{text}/32").parse() }?;
        let range = net.range();
        add("client >=", Some(number(range.first.to_bits().into())));
        add("client <=", Some(number(range.last.to_bits().into())));
    }
    if let Some(s) = f.status {
        let (first, last) = if s < 10 { (s * 100, s * 100 + 99) } else { (s, s) };
        add("status >=", Some(number(first.into())));
        add("status <=", Some(number(last.into())));
    }
    add("site =", f.site.clone().map(Sql::from));
    add("method =", f.method.as_ref().map(|m| m.to_ascii_uppercase().into()));
    // instr() has no special characters.
    add("0 < instr(lower(host),", f.host.as_ref().map(|h| h.to_lowercase().into()));
    add("0 < instr(path,", f.path.clone().map(Sql::from));
    add("time >=", f.since.map(number));
    add("time <=", f.until.map(number));
    add("id <", f.before.map(number));
    let sql: Vec<_> = sql.into_iter().map(|s| if s.contains("instr(") { s + ")" } else { s }).collect();
    let limit = f.limit.unwrap_or(100).min(1000);
    let failed = |e: rusqlite::Error| format!("request log: {e}");
    let db = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(failed)?;
    let mut q = db.prepare(&format!("SELECT * FROM request WHERE {} ORDER BY id DESC LIMIT {limit}", sql.join(" AND "))).map_err(failed)?;
    let rows = q.query_map(params_from_iter(values), |r| {
        Ok(Entry {
            id: r.get(0)?,
            time: r.get(1)?,
            client: Ipv4Addr::from_bits(r.get(2)?),
            site: r.get(3)?,
            method: r.get(4)?,
            host: r.get(5)?,
            path: r.get(6)?,
            status: r.get(7)?,
            size: r.get(8)?,
            milliseconds: r.get(9)?,
            agent: r.get(10)?,
            server: r.get(11)?,
        })
    });
    rows.and_then(Iterator::collect).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn line(client: &str, path: &str, status: u16) -> String {
        serde_json::json!({
            "ClientHost": client, "DownstreamStatus": status, "DownstreamContentSize": 12, "Duration": 3_400_000, "RequestHost": "www.example.com",
            "RequestMethod": "GET", "RequestPath": path, "RouterName": "www@file", "ServiceAddr": "10.0.0.5:80",
            "StartUTC": "2026-12-31T00:35:01.123456789Z", "request_User-Agent": "test"
        })
        .to_string()
    }

    #[test]
    fn reads_and_finds() {
        let d = tempfile::tempdir().unwrap();
        let (path, database) = (d.path().join("access.log"), d.path().join("requests.db"));
        let sites = [("www".to_string(), "Web".to_string())];
        let mut r = Reader::new(&database, &path).unwrap();
        assert_eq!(r.step(&sites).unwrap(), [], "no file yet");
        let mut f = File::create(&path).unwrap();
        let second = line("198.51.100.8", "/b_%", 404);
        write!(f, "{}\nrubbish\n{}", line("198.51.100.7", "/a?token=secret", 200), &second[..50]).unwrap();
        let got = r.step(&sites).unwrap();
        assert_eq!((got.len(), got[0].time, &*got[0].site, &*got[0].path), (1, 1_798_677_301, "Web", "/a"));
        // Goes on in the middle after a restart.
        writeln!(f, "{}", &second[50..]).unwrap();
        let mut r = Reader::new(&database, &path).unwrap();
        assert_eq!(r.step(&sites).unwrap().len(), 1);
        assert_eq!(r.step(&sites).unwrap(), []);

        let find = |f: Filter| search(&database, &f).unwrap().into_iter().map(|e| e.path).collect::<Vec<_>>();
        assert_eq!(find(Filter::default()), ["/b_%", "/a"]);
        assert_eq!(find(Filter { status: Some(4), ..Filter::default() }), ["/b_%"]);
        assert_eq!(find(Filter { client: Some("198.51.100.7".into()), host: Some("Example".into()), ..Filter::default() }), ["/a"]);
        assert_eq!(find(Filter { path: Some("%".into()), method: Some("get".into()), ..Filter::default() }), ["/b_%"]);
        assert_eq!(find(Filter { before: Some(2), site: Some("Web".into()), ..Filter::default() }), ["/a"]);
        assert!(search(&database, &Filter { client: Some("x".into()), ..Filter::default() }).is_err());
    }
}
