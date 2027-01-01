//! When rules were first and last used, created and changed. The kernel counts
//! since the last restart, this remembers.

use crate::{model::Config, store::Meta};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::Path,
    time::Duration,
};

/// Seconds between two looks at the counters, and how exact the times are.
pub const INTERVAL: u64 = 10;

#[derive(Debug, PartialEq, Serialize)]
pub struct Usage {
    pub hits: u64,
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// Counting began here, for rules that are older than this record.
    pub since: u64,
    pub created: u64,
    pub changed: u64,
    /// Who changed it last.
    pub author: String,
}

pub struct Record(Connection);

impl Record {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        Self::open_after(path, &boot)
    }

    fn open_after(path: &Path, boot: &str) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS state (one INTEGER PRIMARY KEY CHECK (one = 1), boot TEXT NOT NULL, version INTEGER NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS rule (
                 id TEXT PRIMARY KEY, hits INTEGER NOT NULL DEFAULT 0, counter INTEGER NOT NULL DEFAULT 0,
                 first INTEGER, last INTEGER, since INTEGER NOT NULL,
                 created INTEGER NOT NULL, changed INTEGER NOT NULL, author TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
             INSERT OR IGNORE INTO state VALUES (1, '', 0);",
        )?;
        // The kernel counts from 0 again.
        if db.execute("UPDATE state SET boot = ?1 WHERE boot <> ?1", [boot])? > 0 {
            db.execute("UPDATE rule SET counter = 0", [])?;
        }
        Ok(Record(db))
    }

    /// The version whose rules are known, 0 for none yet.
    pub fn version(&self) -> rusqlite::Result<u32> {
        self.0.query_row("SELECT version FROM state", [], |r| r.get(0))
    }

    /// Notes which rules are new or different. Rules that are gone stay, since
    /// an older version can bring them back.
    pub fn learn(&mut self, c: &Config, by: &Meta, now: u64) -> rusqlite::Result<()> {
        let t = self.0.transaction()?;
        for r in &c.policy {
            let text = serde_json::to_vec(r).unwrap_or_default();
            let hash: String = Sha256::digest(text)[..8].iter().map(|b| format!("{b:02x}")).collect();
            t.execute(
                "INSERT INTO rule (id, since, created, changed, author, hash) VALUES (?1, ?2, ?3, ?3, ?4, ?5)
                 ON CONFLICT (id) DO UPDATE SET changed = ?3, author = ?4, hash = ?5 WHERE hash <> ?5",
                params![r.id.to_string(), now, by.time, by.author, hash],
            )?;
        }
        t.execute("UPDATE state SET version = ?1", [by.number])?;
        t.commit()
    }

    /// Takes the counters of the kernel, by rule id.
    pub fn count(&mut self, counters: &HashMap<String, u64>, now: u64) -> rusqlite::Result<()> {
        let t = self.0.transaction()?;
        for (name, n) in counters {
            let Some(id) = name.strip_prefix("rule_") else { continue };
            let Some(before) = t.query_row("SELECT counter FROM rule WHERE id = ?1", [id], |r| r.get::<_, u64>(0)).optional()? else {
                continue;
            };
            if *n != before {
                // A smaller number means that it was started again.
                let new = if *n > before { n - before } else { *n };
                t.execute("UPDATE rule SET counter = ?2, hits = hits + ?3 WHERE id = ?1", params![id, n, new])?;
                if new > 0 {
                    t.execute("UPDATE rule SET first = coalesce(first, ?2), last = ?2 WHERE id = ?1", params![id, now])?;
                }
            }
        }
        t.commit()
    }
}

/// By rule id, also rules that are gone.
pub fn read(path: &Path) -> Result<BTreeMap<String, Usage>, String> {
    let read = || {
        let db = crate::logs::reader(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let mut q = db.prepare("SELECT id, hits, first, last, since, created, changed, author FROM rule")?;
        let rows = q.query_map([], |r| {
            let usage = Usage {
                hits: r.get(1)?,
                first: r.get(2)?,
                last: r.get(3)?,
                since: r.get(4)?,
                created: r.get(5)?,
                changed: r.get(6)?,
                author: r.get(7)?,
            };
            Ok((r.get(0)?, usage))
        })?;
        rows.collect::<rusqlite::Result<_>>()
    };
    read().map_err(|e| format!("use of the rules: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(comment: &str) -> Config {
        let mut c = serde_json::to_value(Config::empty("fw".parse().unwrap())).unwrap();
        let any = json!(["any"]);
        c["policy"] = json!([{"id": "a", "name": "A", "from": any, "to": any, "source": any, "destination": any, "services": any, "action": "allow", "comment": comment}]);
        serde_json::from_value(c).unwrap()
    }
    fn meta(number: u32, time: u64, author: &str) -> Meta {
        Meta { number, time, author: author.into(), comment: String::new() }
    }
    fn counters(n: u64) -> HashMap<String, u64> {
        [("rule_a".into(), n), ("rule_gone".into(), 5), ("default_deny".into(), 7)].into()
    }

    #[test]
    fn remembers() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("usage.db");
        let mut r = Record::open_after(&path, "1").unwrap();
        assert_eq!(r.version().unwrap(), 0);
        r.learn(&config(""), &meta(1, 100, "ann"), 150).unwrap();
        r.learn(&config(""), &meta(2, 200, "bob"), 200).unwrap();
        r.count(&counters(0), 210).unwrap();
        let get = || read(&path).unwrap().remove("a").unwrap();
        assert_eq!(
            get(),
            Usage { hits: 0, first: None, last: None, since: 150, created: 100, changed: 100, author: "ann".into() },
            "version 2 did not change it"
        );
        r.count(&counters(3), 220).unwrap();
        r.count(&counters(3), 230).unwrap();
        r.count(&counters(4), 240).unwrap();
        r.learn(&config("new"), &meta(3, 250, "bob"), 250).unwrap();
        drop(r);

        let mut r = Record::open_after(&path, "1").unwrap();
        r.count(&counters(4), 260).unwrap();
        assert_eq!((get().hits, get().last), (4, Some(240)), "the same boot");
        let mut r = Record::open_after(&path, "2").unwrap();
        r.count(&counters(6), 300).unwrap();
        assert_eq!(
            get(),
            Usage { hits: 10, first: Some(220), last: Some(300), since: 150, created: 100, changed: 250, author: "bob".into() }
        );
        r.count(&counters(1), 310).unwrap();
        assert_eq!(get().hits, 11, "a counter that started again");
        assert_eq!(r.version().unwrap(), 3);
        assert_eq!(read(&path).unwrap().len(), 1);
    }
}
