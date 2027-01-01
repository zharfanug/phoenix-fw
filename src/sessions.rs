//! The sessions that are open now, as the kernel knows them.
//!
//! The kernel has all of them, also those of rules that do not log. The
//! traffic log adds the start, the rule, the zones and the application where it has them.

use crate::{
    logs::{Flow, PROTOCOLS, flow, range, reader},
    model::*,
    netlink::{ask, attributes, be32, messages, num, open_socket, request},
    nft::REFUSED,
};
use netlink_sys::SocketAddr;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::Ipv4Addr,
    path::Path,
};

const CT_GET: u16 = 0x101;
const CT_DELETE: u16 = 0x102;
const NESTED: u16 = 0x8000;
/// A dump ends with this message.
const DONE: u16 = 3;
const ERROR: u16 = 2;

const ANSWERED: u32 = 1 << 1;
const OFFLOADED: u32 = 1 << 14;

const MOST: u32 = 1000;

/// Every given field must match.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filter {
    /// As in the filter of the traffic log.
    pub source: Option<String>,
    pub destination: Option<String>,
    pub port: Option<Ports>,
    pub protocol: Option<String>,
    pub app: Option<String>,
    /// Part of the host name.
    pub host: Option<String>,
    pub rule: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub sort: Sort,
    pub limit: Option<u32>,
}

/// What comes first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sort {
    /// Those without a known start come last.
    #[default]
    Newest,
    Oldest,
    /// The most bytes, both ways.
    Largest,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The other side has not answered yet.
    Opening,
    Open,
    Closing,
    /// A rule refused it. The entry drops what still comes.
    Refused,
}

#[derive(Clone, Debug, Serialize)]
pub struct Session {
    /// The kernel's number. It stays as long as the session.
    pub id: u32,
    pub state: State,
    /// Passes without meeting the rules again.
    pub fast: bool,
    /// Seconds until it ends without another packet. Missing on the fast path.
    pub expires: Option<u32>,
    pub protocol: String,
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
    /// The rest is missing if no rule logged it.
    pub start: Option<u64>,
    pub rule: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub app: Option<String>,
    pub host: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Found {
    /// How many there are, and how many match.
    pub total: usize,
    pub matching: usize,
    /// The first of those that match.
    pub sessions: Vec<Session>,
}

struct Entry {
    flow: Flow,
    /// The original direction as the kernel wrote it, to name the session.
    tuple: Vec<u8>,
    status: u32,
    timeout: u32,
    mark: u32,
    tcp: Option<u8>,
}

fn entry(body: &[u8]) -> Option<Entry> {
    let body = body.get(4..)?; // address family, version, group
    let inner = |b, kind| attributes(b).find(|(k, _)| *k == kind).map(|(_, v)| v);
    let number = |kind| inner(body, kind).map_or(0, be32);
    Some(Entry {
        flow: flow(body),
        tuple: inner(body, 1)?.to_vec(),
        status: number(3),
        timeout: number(7),
        mark: number(8),
        tcp: inner(body, 4).and_then(|p| inner(p, 1)).and_then(|t| inner(t, 1)).and_then(|s| s.first().copied()),
    })
}

fn dump() -> io::Result<Vec<Entry>> {
    let s = open_socket()?;
    let mut m = request(CT_GET, 0, false, &[]);
    m[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // a request for all
    s.send_to(&m, &SocketAddr::new(0, 0), 0)?;
    let mut out = Vec::new();
    loop {
        let (reply, _) = s.recv_from_full()?;
        for (kind, body) in messages(&reply) {
            match kind {
                DONE => return Ok(out),
                ERROR => return Err(io::Error::from_raw_os_error(-num(body).map_or(0, i32::from_ne_bytes))),
                CT_GET | 0x100 => out.extend(entry(body)),
                _ => {}
            }
        }
    }
}

/// What the firewall's own programs say to each other is left out.
fn is_internal(e: &Entry) -> bool {
    Ipv4Addr::from(e.flow.orig.src).is_loopback()
}

fn state(e: &Entry) -> State {
    match e.tcp {
        _ if e.mark == REFUSED => State::Refused,
        Some(1 | 2 | 9) => State::Opening,
        Some(4..=8) => State::Closing,
        None if e.status & ANSWERED == 0 => State::Opening,
        _ => State::Open,
    }
}

/// What the log has on a session that is open.
struct Logged {
    from: (u32, u16),
    start: u64,
    rule: String,
    zones: [String; 2],
    app: Option<String>,
    host: Option<String>,
}

fn logged(path: &Path) -> rusqlite::Result<HashMap<u32, Logged>> {
    let db = reader(path)?;
    let mut q = db.prepare("SELECT ct, src, sport, rule, from_zone, to_zone, app, host, start FROM session WHERE ct <> 0")?;
    let rows = q.query_map([], |r| {
        let zones = [r.get(4)?, r.get(5)?];
        Ok((r.get(0)?, Logged { from: (r.get(1)?, r.get(2)?), start: r.get(8)?, rule: r.get(3)?, zones, app: r.get(6)?, host: r.get(7)? }))
    })?;
    rows.collect()
}

fn session(e: &Entry, log: Option<&Logged>) -> Session {
    let (f, o) = (&e.flow, &e.flow.orig);
    let [nat_source, nat_source_port, nat_destination, nat_destination_port] = f.translated();
    let port = |p: Option<u32>| p.and_then(|p| u16::try_from(p).ok());
    let fast = e.status & OFFLOADED != 0;
    // Ids are used again, and the log can be behind.
    let log = log.filter(|l| l.from == (o.src, o.sport));
    let text = |s: &String| (!s.is_empty()).then(|| s.clone());
    Session {
        id: f.id,
        start: log.map(|l| l.start),
        state: state(e),
        fast,
        expires: (!fast).then_some(e.timeout),
        protocol: PROTOCOLS.iter().find(|(k, _)| *k == o.proto).map_or(o.proto.to_string(), |(_, n)| n.to_string()),
        source: o.src.into(),
        source_port: o.sport,
        destination: o.dst.into(),
        destination_port: o.dport,
        nat_source: nat_source.map(Into::into),
        nat_source_port: port(nat_source_port),
        nat_destination: nat_destination.map(Into::into),
        nat_destination_port: port(nat_destination_port),
        sent: f.sent,
        received: f.received,
        rule: log.and_then(|l| text(&l.rule)),
        from: log.and_then(|l| text(&l.zones[0])),
        to: log.and_then(|l| text(&l.zones[1])),
        app: log.and_then(|l| l.app.clone()),
        host: log.and_then(|l| l.host.clone()),
    }
}

/// The filter, ready to be used many times.
struct Test<'a> {
    filter: &'a Filter,
    source: Option<Vec<Range>>,
    destination: Option<Vec<Range>>,
}

impl<'a> Test<'a> {
    fn new(filter: &'a Filter) -> Result<Self, String> {
        let ranges = |text: &Option<String>| -> Result<Option<Vec<Range>>, String> {
            let Some(text) = text else { return Ok(None) };
            let all = text.split(',').map(|t| range(t.trim())).collect::<Result<Vec<_>, _>>()?;
            Ok(Some(merge_ranges(all)))
        };
        if let Some(p) = &filter.protocol
            && !PROTOCOLS.iter().any(|(_, n)| n.eq_ignore_ascii_case(p))
            && p.parse::<u8>().is_err()
        {
            return Err(format!("{p:?} is not a protocol"));
        }
        Ok(Test { filter, source: ranges(&filter.source)?, destination: ranges(&filter.destination)? })
    }

    fn takes(&self, s: &Session) -> bool {
        let f = self.filter;
        let within = |ranges: &Option<Vec<Range>>, a: Ipv4Addr, b: Option<Ipv4Addr>| {
            ranges.as_ref().is_none_or(|all| all.iter().any(|r| r.contains(a) || b.is_some_and(|b| r.contains(b))))
        };
        let same = |want: &Option<String>, is: &Option<String>| want.is_none() || want == is;
        let number = |p: &str| PROTOCOLS.iter().find(|(k, _)| k.to_string() == p).map_or(p.to_string(), |(_, n)| n.to_string());
        within(&self.source, s.source, s.nat_source)
            && within(&self.destination, s.destination, s.nat_destination)
            && f.port.as_ref().is_none_or(|p| p.contains(s.destination_port))
            && f.protocol.as_ref().is_none_or(|p| number(p).eq_ignore_ascii_case(&s.protocol))
            && f.host.as_ref().is_none_or(|h| s.host.as_ref().is_some_and(|is| is.contains(&h.to_ascii_lowercase())))
            && same(&f.app, &s.app)
            && same(&f.rule, &s.rule)
            && same(&f.from, &s.from)
            && same(&f.to, &s.to)
    }
}

/// The sessions that match. `log` is the database of the traffic log.
pub fn list(log: &Path, f: &Filter) -> Result<Found, String> {
    let test = Test::new(f)?;
    let entries = dump().map_err(|e| format!("open sessions: {e}"))?;
    let known = logged(log).map_err(|e| format!("traffic log: {e}"))?;
    let all: Vec<_> = entries.iter().filter(|e| !is_internal(e)).map(|e| session(e, known.get(&e.flow.id))).collect();
    let total = all.len();
    let mut sessions: Vec<_> = all.into_iter().filter(|s| test.takes(s)).collect();
    match f.sort {
        Sort::Newest => sessions.sort_by_key(|s| std::cmp::Reverse((s.start, s.id))),
        Sort::Oldest => sessions.sort_by_key(|s| (s.start.is_none(), s.start, s.id)),
        Sort::Largest => sessions.sort_by_key(|s| std::cmp::Reverse((s.sent.saturating_add(s.received), s.id))),
    }
    let matching = sessions.len();
    sessions.truncate(f.limit.unwrap_or(200).min(MOST) as usize);
    Ok(Found { total, matching, sessions })
}

/// A session that is about to be ended.
pub struct Chosen(Entry);

impl std::fmt::Display for Chosen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let s = session(&self.0, None);
        write!(f, "{} {}:{} to {}:{}", s.protocol, s.source, s.source_port, s.destination, s.destination_port)
    }
}

/// Those of these ids that are still open.
pub fn find(ids: &HashSet<u32>) -> io::Result<Vec<Chosen>> {
    Ok(dump()?.into_iter().filter(|e| ids.contains(&e.flow.id) && !is_internal(e)).map(Chosen).collect())
}

/// Forgets a session. Its next packet must pass the rules as a new one, which
/// TCP cannot do in the middle.
pub fn end(Chosen(e): &Chosen) -> io::Result<()> {
    let id = e.flow.id.to_be_bytes();
    match ask(&open_socket()?, CT_DELETE, 0, &[(1 | NESTED, &e.tuple), (12, &id)]) {
        // It ended by itself.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        request(0, 0, false, &[(kind, value)])[20..].to_vec()
    }

    fn tuple(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let ip = [attribute(1, &src), attribute(2, &dst)].concat();
        let proto = [attribute(1, &[6]), attribute(2, &sport.to_be_bytes()), attribute(3, &dport.to_be_bytes())].concat();
        [attribute(1 | NESTED, &ip), attribute(2 | NESTED, &proto)].concat()
    }

    fn message(id: u32, tcp: u8, status: u32, mark: u32) -> Vec<u8> {
        let orig = tuple([10, 1, 0, 5], [192, 0, 2, 1], 1000, 443);
        let reply = tuple([192, 0, 2, 1], [198, 51, 100, 1], 443, 2000);
        let bytes = |n: u64| attribute(2, &n.to_be_bytes());
        [
            vec![2, 0, 0, 0],
            attribute(1 | NESTED, &orig),
            attribute(2 | NESTED, &reply),
            attribute(3, &status.to_be_bytes()),
            attribute(4 | NESTED, &attribute(1 | NESTED, &attribute(1, &[tcp]))),
            attribute(7, &300u32.to_be_bytes()),
            attribute(8, &mark.to_be_bytes()),
            attribute(9 | NESTED, &bytes(100)),
            attribute(10 | NESTED, &bytes(5000)),
            attribute(12, &id.to_be_bytes()),
        ]
        .concat()
    }

    fn log(sport: u16) -> Logged {
        let zones = ["LAN".into(), "WAN".into()];
        Logged {
            from: (u32::from(Ipv4Addr::new(10, 1, 0, 5)), sport),
            start: 1_800_000_000,
            rule: "Out".into(),
            zones,
            app: Some("ssl".into()),
            host: None,
        }
    }

    #[test]
    fn entries_of_the_kernel() {
        let e = entry(&message(7, 3, ANSWERED, 0)).unwrap();
        let s = session(&e, Some(&log(1000)));
        assert_eq!((s.id, s.state, s.fast, s.expires), (7, State::Open, false, Some(300)));
        assert_eq!((s.start, s.sent, s.received), (Some(1_800_000_000), 100, 5000));
        assert_eq!((s.source.to_string().as_str(), s.source_port, s.destination_port), ("10.1.0.5", 1000, 443));
        assert_eq!((s.nat_source, s.nat_source_port), (Some([198, 51, 100, 1].into()), Some(2000)));
        assert_eq!((s.nat_destination, s.rule.as_deref(), s.app.as_deref()), (None, Some("Out"), Some("ssl")));
        assert_eq!(session(&e, Some(&log(1001))).rule, None, "an older session with the same id");
        let state_of = |tcp, mark| state(&entry(&message(7, tcp, ANSWERED, mark)).unwrap());
        assert_eq!([state_of(1, 0), state_of(7, 0), state_of(3, REFUSED)], [State::Opening, State::Closing, State::Refused]);
        assert_eq!(session(&entry(&message(7, 3, OFFLOADED, 0)).unwrap(), None).expires, None);
        assert_eq!(Chosen(e).to_string(), "tcp 10.1.0.5:1000 to 192.0.2.1:443");
        assert!(entry(&[2, 0, 0, 0]).is_none());
    }

    #[test]
    fn filters() {
        let s = session(&entry(&message(7, 3, ANSWERED, 0)).unwrap(), Some(&log(1000)));
        let takes = |text: &str| {
            let f: Filter = serde_json::from_str(text).unwrap();
            Test::new(&f).map(|t| t.takes(&s))
        };
        for yes in [
            "{}",
            r#"{"source": "10.1.0.0/24"}"#,
            r#"{"source": "198.51.100.1"}"#,
            r#"{"destination": "10.9.0.1,192.0.2.0-192.0.2.9"}"#,
            r#"{"port": "80,443", "protocol": "TCP"}"#,
            r#"{"protocol": "6", "app": "ssl", "rule": "Out", "from": "LAN"}"#,
        ] {
            assert_eq!(takes(yes), Ok(true), "{yes}");
        }
        for no in [r#"{"source": "10.1.1.0/24"}"#, r#"{"port": "80"}"#, r#"{"protocol": "udp"}"#, r#"{"host": "a"}"#, r#"{"to": "LAN"}"#] {
            assert_eq!(takes(no), Ok(false), "{no}");
        }
        assert!(takes(r#"{"source": "x"}"#).is_err() && takes(r#"{"protocol": "x"}"#).is_err());
    }
}
