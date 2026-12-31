//! Takes packets from the kernel and gives them back (NFQUEUE).

use super::{Classes, FROM_CLIENT, FROM_SERVER, Found, Key, Stream, key};
use crate::netlink::{ask, attributes, be32, messages, open_socket, request};
use netlink_sys::{Socket, SocketAddr};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

const PACKET: u16 = 0x300;
const VERDICT: u16 = 0x301;
const CONFIG: u16 = 0x302;

const DROP: u32 = 0;
const ACCEPT: u32 = 1;
/// Pass the rules again from the start.
const REPEAT: u32 = 4;

const MAX_SESSIONS: usize = 200_000;
const MAX_BYTES: usize = 128 << 20;

/// Gets the conntrack id and what the session is, before the rules see it.
pub type Report = Box<dyn Fn(u32, &Found) + Send>;

enum State {
    Open(Stream),
    /// Packets can still be waiting in the queue when a session is decided.
    /// They pass by the mark of the session. `again` counts them.
    Done {
        found: Found,
        rules: u32,
        again: u8,
    },
}

/// Packets that follow each other closely can have different conntrack ids,
/// because the kernel keeps an entry only when its first packet has passed.
/// The first of them stays, so only its packets are decided.
struct Session {
    seen: Instant,
    id: u32,
    other: Option<u32>,
    state: State,
}

struct Table {
    /// With the conntrack id for protocols without ports.
    sessions: HashMap<(Key, u32), Session>,
    bytes: usize,
    cleaned: Instant,
    report: Report,
}

#[derive(Debug, PartialEq)]
struct Verdict {
    what: u32,
    mark: Option<u32>,
}

impl Table {
    fn new(report: Report) -> Self {
        Table { sessions: HashMap::new(), bytes: 0, cleaned: Instant::now(), report }
    }

    fn clean(&mut self, now: Instant) {
        if now.duration_since(self.cleaned) < Duration::from_secs(5) {
            return;
        }
        self.cleaned = now;
        self.sessions.retain(|_, s| {
            let keep = match &s.state {
                State::Open(s) if s.size() == 0 => 120,
                _ => 30,
            };
            now.duration_since(s.seen) < Duration::from_secs(keep)
        });
        self.bytes = self.sessions.values().map(|s| if let State::Open(s) = &s.state { s.size() } else { 0 }).sum();
    }

    fn packet(&mut self, id: u32, packet: &[u8], from_client: bool, classes: &Classes, now: Instant) -> Verdict {
        self.clean(now);
        let pass = Verdict { what: ACCEPT, mark: None };
        let (key, starts) = match key(packet, from_client) {
            Some((key, starts)) => ((key, 0), starts),
            None => (((0, [0; 6], [0; 6]), id), false),
        };
        if starts && matches!(self.sessions.get(&key), Some(Session { state: State::Done { .. }, .. })) {
            // The client uses its port again.
            self.sessions.remove(&key);
        }
        if !self.sessions.contains_key(&key) && (self.sessions.len() >= MAX_SESSIONS || self.bytes >= MAX_BYTES) {
            return Verdict { what: DROP, mark: None };
        }
        let new = || Session { seen: now, id, other: None, state: State::Open(Stream::default()) };
        let s = self.sessions.entry(key).or_insert_with(new);
        s.seen = now;
        if s.id != id && s.other.replace(id) == Some(id) {
            // It is the one that stays after all.
            (s.id, s.other) = (id, None);
            if let State::Done { rules, .. } = &mut s.state {
                *rules = 0;
            }
        }
        if let State::Open(stream) = &mut s.state {
            let before = stream.size();
            let found = stream.add(packet, from_client);
            self.bytes = (self.bytes + stream.size()).saturating_sub(before);
            let Some(found) = found else { return pass };
            self.bytes = self.bytes.saturating_sub(stream.size());
            s.state = State::Done { found, rules: 0, again: 0 };
        }
        let State::Done { found, rules, again } = &mut s.state else { return pass };
        if !from_client || s.id != id {
            // The rules know zones only in the direction of the client.
            return pass;
        }
        let current = classes.range().0;
        if *rules == current && *again < 100 {
            *again += 1;
            return Verdict { what: REPEAT, mark: None };
        }
        (*rules, *again) = (current, 0);
        (self.report)(id, found);
        Verdict { what: REPEAT, mark: Some(classes.mark(found)) }
    }
}

fn open() -> io::Result<Socket> {
    let s = open_socket()?;
    // Losing packets is noticed by those who sent them.
    s.set_no_enobufs(true)?;
    for queue in [FROM_CLIENT, FROM_SERVER] {
        // Take the queue. Whole packets, many of them, and the session of each.
        ask(&s, CONFIG, queue, &[(1, &[1, 0, 0, 2])])?;
        ask(&s, CONFIG, queue, &[(2, &[0, 0, 0xff, 0xff, 2])])?;
        ask(&s, CONFIG, queue, &[(3, &16_384u32.to_be_bytes())])?;
        ask(&s, CONFIG, queue, &[(4, &2u32.to_be_bytes()), (5, &2u32.to_be_bytes())])?;
    }
    Ok(s)
}

/// Works for ever. Without it, sessions of rules that ask for an application
/// do not pass.
pub fn run(classes: &Mutex<Arc<Classes>>, report: Report) {
    let mut table = Table::new(report);
    loop {
        let e = match open() {
            Ok(s) => serve(&s, classes, &mut table),
            Err(e) => e,
        };
        eprintln!("App-ID: {e}, trying again");
        thread::sleep(Duration::from_secs(1));
    }
}

fn serve(s: &Socket, classes: &Mutex<Arc<Classes>>, table: &mut Table) -> io::Error {
    loop {
        let b = match s.recv_from_full() {
            Ok((b, _)) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return e,
        };
        for (kind, body) in messages(&b) {
            if kind != PACKET {
                continue;
            }
            let queue = body.get(2..4).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
            let (mut number, mut packet, mut session) = (None, &[][..], None);
            for (kind, v) in attributes(body.get(4..).unwrap_or_default()) {
                match kind {
                    1 => number = v.get(..4),
                    10 => packet = v,
                    11 => session = attributes(v).find(|(k, _)| *k == 12).map(|(_, id)| be32(id)),
                    _ => {}
                }
            }
            let Some(number) = number else { continue };
            let current = classes.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let v = match session {
                Some(id) => table.packet(id, packet, queue == FROM_CLIENT, &current, Instant::now()),
                None => Verdict { what: DROP, mark: None },
            };
            let head = [&v.what.to_be_bytes(), number].concat();
            let mark = v.mark.unwrap_or(0).to_be_bytes();
            let all: [(u16, &[u8]); 2] = [(2, &head), (3, &mark)];
            let m = request(VERDICT, queue, false, if v.mark.is_some() { &all } else { &all[..1] });
            if let Err(e) = s.send_to(&m, &SocketAddr::new(0, 0), 0) {
                return e;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Config;
    use std::sync::mpsc::channel;

    #[test]
    fn a_session_is_decided_once() {
        let any = "[\"any\"]";
        let config = |app: &str| -> Config {
            serde_json::from_str(&format!(
                r#"{{"hostname": "fw", "policy": [{{"id": "a", "name": "a", "from": {any}, "to": {any}, "source": {any},
                    "destination": {any}, "services": {any}, "apps": ["{app}"], "action": "allow"}}]}}"#
            ))
            .unwrap()
        };
        let (one, two) = (Classes::new(&config("ssh")), Classes::new(&config("ssl")));
        let (tx, rx) = channel();
        let mut t = Table::new(Box::new(move |id, f| tx.send((id, f.protocol)).unwrap()));
        let packet = |[a, b]: [u8; 2], [p, q]: [u8; 2], flags, data: &[u8]| {
            let mut m = vec![0x45, 0, 0, 40 + data.len() as u8, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, a, 10, 0, 0, b];
            m.extend([4, p, 0, q, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
            [m, data.to_vec()].concat()
        };
        let segment = |data: &[u8]| packet([1, 2], [0, 22], 0x18, data);
        let answer = |data: &[u8]| {
            let mut m = packet([2, 1], [0, 0], 0x18, data);
            m[20..24].copy_from_slice(&[0, 22, 4, 0]);
            m
        };
        let now = Instant::now();
        let is = |what, mark| Verdict { what, mark };
        assert_eq!(t.packet(7, &segment(b""), true, &one, now), is(ACCEPT, None));
        // The server speaks first, but the client's next packet decides.
        assert_eq!(t.packet(7, &answer(b"SSH-2.0-x\r\n"), false, &one, now), is(ACCEPT, None));
        let mark = one.mark(&Found { protocol: "ssh", host: None });
        assert_eq!(t.packet(7, &segment(b""), true, &one, now), is(REPEAT, Some(mark)));
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [(7, "ssh")], "known to the log before the rules");
        assert_eq!(t.packet(7, &segment(b"x"), true, &one, now), is(REPEAT, None), "was waiting");
        assert_eq!(t.packet(9, &segment(b"x"), true, &one, now), is(ACCEPT, None), "an entry that does not stay");
        assert_eq!(t.packet(7, &segment(b"x"), true, &one, now), is(REPEAT, None));
        assert!(t.packet(7, &segment(b"x"), true, &two, now).mark.is_some_and(|m| m != mark), "other rules now");
        // A packet that comes back again and again gets its class at last.
        assert!((0..200).any(|_| t.packet(7, &segment(b"x"), true, &two, now).mark.is_some()));
        // The same port again, for another session.
        assert_eq!(t.packet(8, &packet([1, 2], [0, 22], 2, b""), true, &two, now), is(ACCEPT, None));
        assert_eq!(t.sessions.len(), 1);
        let later = now + Duration::from_secs(130);
        assert_eq!(t.packet(9, &packet([1, 3], [0, 22], 0x18, b"SSH-"), true, &two, later).what, REPEAT);
        assert_eq!((t.sessions.len(), t.bytes), (1, 0));
    }
}
