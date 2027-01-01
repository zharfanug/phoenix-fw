//! Sums over the traffic log: who used how much in some time, and for what.

use crate::logs::{Filter, PROTOCOLS, condition, reader};
use rusqlite::{Connection, OptionalExtension, params_from_iter};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    path::Path,
};

/// The most sessions that are added up, the newest first. This limits time and
/// memory.
const MAX_SESSIONS: usize = 2_000_000;
/// Parts of the time line.
const STEPS: u64 = 60;
/// How many values are returned by bytes, and as many by sessions.
const TOP: usize = 10;
const HOUR: u64 = 3600;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Sum {
    pub sessions: u64,
    /// Of the sessions.
    pub blocked: u64,
    /// Known when a session has ended.
    pub sent: u64,
    pub received: u64,
}

impl Sum {
    fn add(&mut self, s: Sum) {
        self.sessions += s.sessions;
        self.blocked += s.blocked;
        self.sent = self.sent.saturating_add(s.sent);
        self.received = self.received.saturating_add(s.received);
    }
    fn bytes(&self) -> u64 {
        self.sent.saturating_add(self.received)
    }
}

#[derive(Debug, Serialize)]
pub struct Value {
    /// Empty if not known.
    pub value: String,
    #[serde(flatten)]
    pub sum: Sum,
}

#[derive(Debug, Serialize)]
pub struct Top {
    /// How many different ones there are.
    pub different: usize,
    /// The first by bytes and the first by sessions.
    pub values: Vec<Value>,
}

#[derive(Debug, Serialize)]
pub struct Activity {
    pub since: u64,
    pub until: u64,
    /// The log had more sessions than are added up, or begins later. This is
    /// the time of the first one in the sums.
    pub begins: Option<u64>,
    /// Length of each part of `times`, in seconds.
    pub step: u64,
    pub times: Vec<Sum>,
    pub total: Sum,
    pub top: BTreeMap<&'static str, Top>,
}

#[derive(Default)]
struct Texts(HashMap<String, Sum>);

impl Texts {
    fn add(&mut self, key: &str, s: Sum) {
        match self.0.get_mut(key) {
            Some(sum) => sum.add(s),
            None => drop(self.0.insert(key.into(), s)),
        }
    }
}

fn top<K: Ord>(all: impl IntoIterator<Item = (K, Sum)>, name: impl Fn(&K) -> String) -> Top {
    let mut all: Vec<_> = all.into_iter().collect();
    let different = all.len();
    // Ends with the key, so equal ones do not change places.
    all.sort_by(|(a, x), (b, y)| y.sessions.cmp(&x.sessions).then_with(|| a.cmp(b)));
    let rest = all.split_off(TOP.min(all.len()));
    let mut by_bytes: Vec<_> = rest.into_iter().filter(|(_, s)| s.bytes() > 0).collect();
    by_bytes.sort_by(|(a, x), (b, y)| y.bytes().cmp(&x.bytes()).then_with(|| a.cmp(b)));
    all.extend(by_bytes.into_iter().take(TOP));
    Top { different, values: all.into_iter().map(|(k, sum)| Value { value: name(&k), sum }).collect() }
}

/// The first session that started at `time` or later. Ids grow with the time,
/// so this needs to look at few of them.
fn first_since(db: &Connection, time: u64) -> rusqlite::Result<u64> {
    let (mut low, mut high): (u64, u64) =
        db.query_row("SELECT coalesce(min(id), 0), coalesce(max(id), 0) + 1 FROM session", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let mut next = db.prepare("SELECT start FROM session WHERE id >= ?1 ORDER BY id LIMIT 1")?;
    while low < high {
        let middle = low + (high - low) / 2;
        let start: Option<u64> = next.query_row([middle], |r| r.get(0)).optional()?;
        if start.is_some_and(|s| s < time) { low = middle + 1 } else { high = middle }
    }
    Ok(low)
}

/// Without times, the last hour.
pub fn read(path: &Path, f: &Filter, now: u64) -> Result<Activity, String> {
    let until = f.until.unwrap_or(now);
    let since = f.since.unwrap_or_else(|| until.saturating_sub(HOUR));
    if since >= until {
        return Err("the time ends before it begins".into());
    }
    sum(path, f, since, until, MAX_SESSIONS).map_err(|e| format!("traffic log: {e}"))
}

fn sum(path: &Path, f: &Filter, since: u64, until: u64, most: usize) -> Result<Activity, String> {
    let (condition, values) = condition(f)?;
    let db = reader(path).map_err(|e| e.to_string())?;
    let add_up = || {
        let sql = format!(
            "SELECT start, action, rule, from_zone, to_zone, proto, src, dst, dport, sent, received, app, host FROM session
             WHERE id >= {} AND start BETWEEN {since} AND {until} AND {condition} ORDER BY id DESC LIMIT {most}",
            first_since(&db, since)?
        );
        let step = (until - since).div_ceil(STEPS).max(1);
        let mut times = vec![Sum::default(); usize::try_from((until - since) / step + 1).unwrap_or(1)];
        let (mut total, mut begins) = (Sum::default(), None);
        let [mut rules, mut from, mut to, mut apps, mut hosts] = [(); 5].map(|()| Texts::default());
        let [mut sources, mut destinations] = [(); 2].map(|()| HashMap::<u32, Sum>::new());
        let mut services = HashMap::<(u8, u16), Sum>::new();
        let mut q = db.prepare(&sql)?;
        let mut rows = q.query(params_from_iter(values))?;
        while let Some(r) = rows.next()? {
            let text = |n| Ok::<_, rusqlite::Error>(r.get_ref(n)?.as_str_or_null()?.unwrap_or_default());
            let start: u64 = r.get(0)?;
            let blocked = u64::from(text(1)? != "allow");
            let s = Sum { sessions: 1, blocked, sent: r.get(9)?, received: r.get(10)? };
            total.add(s);
            if let Some(t) = usize::try_from((start - since) / step).ok().and_then(|n| times.get_mut(n)) {
                t.add(s);
            }
            rules.add(text(2)?, s);
            from.add(text(3)?, s);
            to.add(text(4)?, s);
            apps.add(text(11)?, s);
            let host = text(12)?;
            if !host.is_empty() {
                hosts.add(host, s);
            }
            sources.entry(r.get(6)?).or_default().add(s);
            destinations.entry(r.get(7)?).or_default().add(s);
            services.entry((r.get(5)?, r.get(8)?)).or_default().add(s);
            if total.sessions == most as u64 {
                begins = Some(start);
            }
        }
        if begins.is_none() {
            let oldest: Option<u64> = db.query_row("SELECT start FROM session ORDER BY id LIMIT 1", [], |r| r.get(0)).optional()?;
            begins = oldest.filter(|o| *o > since);
        }
        let texts = |t: Texts| top(t.0, String::clone);
        let addresses = |t: HashMap<u32, Sum>| top(t, |a| Ipv4Addr::from(*a).to_string());
        let service = |(proto, port): &(u8, u16)| {
            let name = PROTOCOLS.iter().find(|(k, _)| k == proto).map_or(proto.to_string(), |(_, n)| n.to_string());
            if *port == 0 { name } else { format!("{name}/{port}") }
        };
        let top = BTreeMap::from([
            ("rule", texts(rules)),
            ("from", texts(from)),
            ("to", texts(to)),
            ("app", texts(apps)),
            ("host", texts(hosts)),
            ("source", addresses(sources)),
            ("destination", addresses(destinations)),
            ("service", top(services, service)),
        ]);
        Ok::<_, rusqlite::Error>(Activity { since, until, begins, step, times, total, top })
    };
    add_up().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::open;

    /// One session a second from 1000 on, each with its number as bytes.
    fn log(n: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("logs.db");
        let db = open(&path).unwrap();
        for i in 0..n {
            let (action, rule) = if i % 4 == 0 { ("deny", "default") } else { ("allow", "Web") };
            db.execute(
                "INSERT INTO session (ct, start, action, rule, from_zone, to_zone, proto, src, sport, dst, dport, sent, app)
                 VALUES (0, ?1, ?2, ?3, 'LAN', 'WAN', 6, ?4, 1, 1, 443, ?5, ?6)",
                rusqlite::params![1000 + i, action, rule, i % 30, i, (i % 2 == 0).then_some("tls")],
            )
            .unwrap();
        }
        (d, path)
    }

    #[test]
    fn sums() {
        let (_d, path) = log(200);
        let f = Filter { since: Some(1000), until: Some(1199), ..Filter::default() };
        let a = read(&path, &f, 5000).unwrap();
        assert_eq!(a.total, Sum { sessions: 200, blocked: 50, sent: 199 * 100, received: 0 });
        assert_eq!((a.step, a.times.len(), a.begins), (4, 50, None));
        assert_eq!(a.times[0], Sum { sessions: 4, blocked: 1, sent: 6, received: 0 });
        assert_eq!(a.times.iter().map(|t| t.sessions).sum::<u64>(), 200);
        assert_eq!((a.top["source"].different, a.top["source"].values.len()), (30, 20));
        assert_eq!(a.top["app"].values.iter().map(|v| (v.value.as_str(), v.sum.sessions)).collect::<Vec<_>>(), [("", 100), ("tls", 100)]);
        assert_eq!(a.top["service"].values[0].value, "tcp/443");
        assert!(a.top["host"].values.is_empty());

        let some = |f: Filter| read(&path, &f, 5000).unwrap().total.sessions;
        assert_eq!(some(Filter { rule: Some("default".into()), since: Some(1100), until: Some(1199), ..Filter::default() }), 25);
        assert_eq!(some(Filter { since: Some(1150), until: Some(3000), ..Filter::default() }), 50);
        assert_eq!(some(Filter::default()), 0, "the last hour");
        assert!(read(&path, &Filter { since: Some(9), until: Some(9), ..Filter::default() }, 1).is_err());
    }

    #[test]
    fn says_where_it_begins() {
        let (_d, path) = log(100);
        let f = Filter::default();
        assert_eq!(sum(&path, &f, 0, 2000, 1000).unwrap().begins, Some(1000), "the log begins later");
        let a = sum(&path, &f, 1000, 2000, 10).unwrap();
        assert_eq!((a.total.sessions, a.begins), (10, Some(1090)), "only the newest");
    }

    #[test]
    fn first_of_a_time() {
        let (_d, path) = log(50);
        let db = open(&path).unwrap();
        db.execute("DELETE FROM session WHERE id < 10 OR id BETWEEN 20 AND 30", []).unwrap();
        let first = |t| first_since(&db, t).unwrap();
        // Session 10 is from 1009. Any id up to the next session is right.
        assert!(first(0) <= 10);
        assert_eq!(first(1015), 16);
        assert!((20..=31).contains(&first(1025)));
        assert!(first(5000) > 50);
        db.execute("DELETE FROM session", []).unwrap();
        first(1);
    }
}
