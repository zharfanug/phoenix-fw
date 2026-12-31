//! Recognises protocols by their first bytes, and the host name in them.

use super::quic::{self, Quic};
use std::collections::BTreeMap;

/// What a session is. `host` is the name the client asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub protocol: &'static str,
    pub host: Option<String>,
}

fn found(protocol: &'static str) -> Answer {
    Answer::Found(Found { protocol, host: None })
}

#[derive(Debug, PartialEq)]
enum Answer {
    Found(Found),
    /// This can become something. Wait for more.
    More,
    Nothing,
}

/// How much of one direction is kept. A large TLS greeting has about 2 kB.
const MAX_BYTES: usize = 12 << 10;
/// Packets with data after which a session stays unknown.
const MAX_PACKETS: u8 = 12;

/// The start of one direction of a TCP session, in order.
#[derive(Debug, Default)]
struct Side {
    /// Sequence number of the first byte.
    start: Option<u32>,
    data: Vec<u8>,
    early: BTreeMap<usize, Vec<u8>>,
}

impl Side {
    fn add(&mut self, seq: u32, data: &[u8]) {
        let at = seq.wrapping_sub(*self.start.get_or_insert(seq)) as usize;
        if at.saturating_add(data.len()) > MAX_BYTES {
            return;
        }
        if at > self.data.len() {
            if self.early.len() < 16 {
                self.early.insert(at, data.to_vec());
            }
            return;
        }
        // What came first counts, as it does for most receivers.
        self.data.extend(data.iter().skip(self.data.len() - at));
        while let Some((at, _)) = self.early.first_key_value().filter(|(at, _)| **at <= self.data.len()) {
            let at = *at;
            let later = self.early.remove(&at).unwrap_or_default();
            self.data.extend(later.into_iter().skip(self.data.len() - at));
        }
    }

    fn size(&self) -> usize {
        self.data.len() + self.early.values().map(Vec::len).sum::<usize>()
    }
}

/// One session, until it is known.
#[derive(Debug, Default)]
pub struct Stream {
    client: Side,
    server: Side,
    quic: Option<Quic>,
    packets: u8,
}

/// Which session a packet belongs to: protocol, client and server.
pub type Key = (u8, [u8; 6], [u8; 6]);

/// The session of a TCP or UDP packet, and whether it asks for a new one.
pub fn key(packet: &[u8], from_client: bool) -> Option<(Key, bool)> {
    let p = ip(packet).filter(|p| [6, 17].contains(&p.protocol))?;
    let side = |address: usize, port: usize| -> Option<[u8; 6]> {
        let mut out = [0; 6];
        out[..4].copy_from_slice(packet.get(address..address + 4)?);
        out[4..].copy_from_slice(p.body.get(port..port + 2)?);
        Some(out)
    };
    let (a, b) = (side(12, 0)?, side(16, 2)?);
    // SYN without ACK
    let is_new = p.protocol == 6 && p.body.get(13).is_some_and(|flags| flags & 0x12 == 2);
    Some((if from_client { (p.protocol, a, b) } else { (p.protocol, b, a) }, is_new))
}

struct Packet<'a> {
    protocol: u8,
    /// Everything after the IP header.
    body: &'a [u8],
}

fn ip(b: &[u8]) -> Option<Packet<'_>> {
    let header = usize::from(b.first()? & 15) * 4;
    let total = usize::from(be16(b, 2)?);
    let is_whole = be16(b, 6)? & 0x3fff == 0;
    let body = b.get(header..total.min(b.len()))?;
    // The kernel puts fragments together first, so there are none.
    (b[0] >> 4 == 4 && header >= 20 && is_whole).then_some(Packet { protocol: *b.get(9)?, body })
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

impl Stream {
    /// Bytes held in memory.
    pub fn size(&self) -> usize {
        self.client.size() + self.server.size() + self.quic.as_ref().map_or(0, Quic::size)
    }

    /// Adds an IP packet. `None`: it is not known yet, let the packet pass.
    pub fn add(&mut self, packet: &[u8], from_client: bool) -> Option<Found> {
        let unknown = |protocol| Some(Found { protocol, host: None });
        let Some(p) = ip(packet) else { return unknown("other_ip") };
        let answer = match p.protocol {
            1 => found(if p.body.first() == Some(&8) { "ping" } else { "icmp" }),
            6 => {
                let (Some(seq), Some(offset), Some(flags)) = (be32(p.body, 4), p.body.get(12), p.body.get(13)) else { return None };
                let data = p.body.get(usize::from(offset >> 4) * 4..).unwrap_or_default();
                let side = if from_client { &mut self.client } else { &mut self.server };
                let mut seq = seq;
                if flags & 2 != 0 {
                    // The first byte has the number after that of the greeting.
                    seq = seq.wrapping_add(1);
                    side.start = Some(seq);
                }
                if data.is_empty() {
                    return None;
                }
                side.add(seq, data);
                self.packets += 1;
                match tcp(&self.client.data, &self.server.data) {
                    Answer::More if self.packets < MAX_PACKETS => Answer::More,
                    Answer::Found(f) => Answer::Found(f),
                    _ => found("unknown_tcp"),
                }
            }
            17 => {
                let data = p.body.get(8..).unwrap_or_default();
                if !from_client {
                    return None;
                }
                self.packets += 1;
                match udp(data, be16(p.body, 2).unwrap_or(0), &mut self.quic) {
                    Answer::More if self.packets < MAX_PACKETS => Answer::More,
                    Answer::Found(f) => Answer::Found(f),
                    _ => found("unknown_udp"),
                }
            }
            _ => found("other_ip"),
        };
        match answer {
            Answer::Found(f) => Some(f),
            _ => None,
        }
    }
}

/// `data` starts with `start`, or can still become it.
fn starts(data: &[u8], start: &[u8]) -> bool {
    let n = data.len().min(start.len());
    data[..n] == start[..n]
}

fn tcp(client: &[u8], server: &[u8]) -> Answer {
    if client.is_empty() {
        return banner(server);
    }
    for test in [tls, http, |c: &[u8]| fixed(c)] {
        match test(client) {
            Answer::Nothing => {}
            a => return a,
        }
    }
    let line = client.split(|b| *b == b'\n').next().unwrap_or_default().to_ascii_uppercase();
    let says = |words: &[&str]| words.iter().any(|w| starts(&line, w.as_bytes()));
    if server.starts_with(b"220") {
        if says(&["EHLO ", "HELO ", "LHLO "]) {
            return found("smtp");
        }
        if says(&["USER ", "AUTH TLS", "AUTH SSL", "FEAT", "OPTS "]) {
            return found("ftp");
        }
    }
    match banner(server) {
        a @ Answer::Found(_) => a,
        // Too short to say anything.
        _ if client.len() < 8 => Answer::More,
        _ => Answer::Nothing,
    }
}

/// Protocols where the server speaks first.
fn banner(b: &[u8]) -> Answer {
    let is = |s: &[u8]| b.starts_with(s);
    if is(b"SSH-") {
        found("ssh")
    } else if is(b"+OK") {
        found("pop3")
    } else if is(b"* OK") || is(b"* PREAUTH") {
        found("imap")
    } else if is(b"RFB 00") {
        found("vnc")
    } else if is(b"@RSYNCD:") {
        found("rsync")
    } else if b.len() > 5 && b[3] == 0 && b[4] == 10 && b[5].is_ascii_digit() {
        found("mysql")
    } else if b.len() > 2 && b[0] == 0xff && (0xfb..=0xfe).contains(&b[1]) {
        found("telnet")
    } else {
        Answer::More
    }
}

/// Protocols with a clear first message from the client.
fn fixed(c: &[u8]) -> Answer {
    let texts: [(&[u8], &'static str); 14] = [
        (b"SSH-", "ssh"),
        (b"RFB 00", "vnc"),
        (b"@RSYNCD:", "rsync"),
        (b"\x13BitTorrent protocol", "bittorrent"),
        (b"AMQP", "amqp"),
        (b"\x00\x00\x00\x08\x04\xd2\x16\x2f", "postgresql"),
        (b"\x00\x00\x00\x08\x04\xd2\x16\x30", "postgresql"),
        (b"REGISTER sip:", "sip"),
        (b"INVITE sip:", "sip"),
        (b"OPTIONS sip:", "sip"),
        (b"OPTIONS rtsp:", "rtsp"),
        (b"DESCRIBE rtsp:", "rtsp"),
        (b"\x12\x01\x00", "mssql"),
        (b"\x05\x01\x00", "http_proxy"),
    ];
    // SOCKS above counts as proxy too.
    if let Some((text, id)) = texts.iter().find(|(t, _)| starts(c, t)) {
        return if c.len() >= text.len() { found(id) } else { Answer::More };
    }
    if c.len() < 8 {
        return Answer::Nothing;
    }
    let len32 = be32(c, 0).unwrap_or(0) as usize;
    let len16 = usize::from(be16(c, 0).unwrap_or(0));
    if c[0] == 3 && c[1] == 0 && c[5] == 0xe0 {
        return found("rdp");
    }
    if c[0] == 0 && matches!(&c[4..8], b"\xffSMB" | b"\xfeSMB" | b"\xfdSMB") {
        return found("smb");
    }
    if (8..10_000).contains(&len32) && c[4..8] == [0, 3, 0, 0] {
        return found("postgresql");
    }
    if (16..65_536).contains(&len32) && [0x60, 0x6a, 0x6c].contains(&c[4]) {
        return found("kerberos");
    }
    if c[0] == 0x10 && c.get(4..8) == Some(b"MQTT") || c.get(4..10) == Some(b"MQIsdp") {
        return found("mqtt");
    }
    if c[0] == b'*' && c[1].is_ascii_digit() && c[2..4] == *b"\r\n" && c[4] == b'$' {
        return found("redis");
    }
    if is_ldap(c) {
        return found("ldap");
    }
    if len16 + 2 == c.len() && is_dns(&c[2..]) {
        return found("dns");
    }
    if len16 + 2 == c.len() && c[2] >> 3 == 7 && c.len() >= 16 {
        return found("openvpn");
    }
    if c[0] == 3 && c.len() >= 1537 && c[5..9] == [0; 4] {
        return found("rtmp");
    }
    if c[0] == 0xff && (0xfb..=0xfe).contains(&c[1]) {
        return found("telnet");
    }
    Answer::Nothing
}

/// A message that begins with its number and a bind, search or StartTLS.
fn is_ldap(c: &[u8]) -> bool {
    if c[0] != 0x30 {
        return false;
    }
    let skip = if c[1] & 0x80 == 0 { 2 } else { 2 + usize::from(c[1] & 0x7f) };
    let Some([2, n]) = c.get(skip..skip + 2) else { return false };
    (1..=4).contains(n) && c.get(skip + 2 + usize::from(*n)).is_some_and(|op| [0x60, 0x63, 0x77].contains(op))
}

fn is_dns(b: &[u8]) -> bool {
    // A query with one question.
    if b.len() < 17 || b[2] & 0xf8 != 0 || b[4..6] != [0, 1] || b[6..10] != [0; 4] {
        return false;
    }
    let mut at = 12;
    while let Some(n) = b.get(at).copied() {
        if n > 63 {
            return false;
        }
        at += 1 + usize::from(n);
        if n == 0 {
            // Type and class. Names for local networks use the upper bit.
            return be16(b, at + 2).is_some_and(|class| [1, 3, 255].contains(&(class & 0x7fff)));
        }
    }
    false
}

/// A host name as it is compared: small letters, no port, no dot at the end.
fn host(b: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(b).ok()?.trim();
    let name = text.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(text, |(n, _)| n);
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let good = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
    (!name.is_empty() && name.len() <= 253 && name.bytes().all(good)).then_some(name)
}

fn http(c: &[u8]) -> Answer {
    const METHODS: [&str; 11] =
        ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PRI * ", "PROPFIND "];
    if !METHODS.iter().any(|m| starts(c, m.as_bytes())) || c.windows(5).take(24).any(|w| w == b" rtsp" || w == b" sip:") {
        return Answer::Nothing;
    }
    let target = c.split(|b| *b == b' ').nth(1).unwrap_or_default();
    let mut lines = c.split_inclusive(|b| *b == b'\n').filter(|l| l.ends_with(b"\n"));
    let Some(first) = lines.next() else { return Answer::More };
    if !first.windows(6).any(|w| w == b" HTTP/") {
        return Answer::Nothing;
    }
    if c.starts_with(b"CONNECT ") {
        return Answer::Found(Found { protocol: "http_proxy", host: host(target) });
    }
    for l in lines {
        let l = l.trim_ascii();
        if l.is_empty() {
            return found("http");
        }
        let (key, value) = l.split_at(l.iter().position(|b| *b == b':').unwrap_or(l.len()));
        if key.eq_ignore_ascii_case(b"host") {
            return Answer::Found(Found { protocol: "http", host: host(value.get(1..).unwrap_or_default()) });
        }
    }
    Answer::More
}

fn tls(c: &[u8]) -> Answer {
    if !starts(c, &[0x16, 3]) || c.get(2).is_some_and(|v| *v > 4) || c.get(5).is_some_and(|kind| *kind != 1) {
        return Answer::Nothing;
    }
    // The greeting can be spread over several records.
    let (mut hello, mut rest) = (Vec::new(), c);
    while let (Some(0x16), Some(len)) = (rest.first(), be16(rest, 3)) {
        let end = 5 + usize::from(len);
        hello.extend_from_slice(rest.get(5..end.min(rest.len())).unwrap_or_default());
        rest = rest.get(end..).unwrap_or_default();
    }
    client_hello(&hello, "ssl")
}

/// Reads the server name out of a TLS greeting.
fn client_hello(b: &[u8], protocol: &'static str) -> Answer {
    let Some(size) = be32(b, 0) else { return Answer::More };
    if size >> 24 != 1 {
        return Answer::Nothing;
    }
    let Some(b) = b.get(4..4 + (size & 0xff_ffff) as usize) else { return Answer::More };
    Answer::Found(Found { protocol, host: server_name(b) })
}

fn server_name(b: &[u8]) -> Option<String> {
    // Version and random number, session, cipher suites, compression.
    let mut at = 34;
    at += 1 + usize::from(*b.get(at)?);
    at += 2 + usize::from(be16(b, at)?);
    at += 1 + usize::from(*b.get(at)?);
    let mut rest = b.get(at + 2..)?;
    loop {
        let (kind, len) = (be16(rest, 0)?, usize::from(be16(rest, 2)?));
        let body = rest.get(4..4 + len)?;
        if kind == 0 {
            // A list, but only host names (0) exist, and only one.
            let len = usize::from(be16(body, 3)?);
            return if body.get(2) == Some(&0) { host(body.get(5..5 + len)?) } else { None };
        }
        rest = rest.get(4 + len..)?;
    }
}

fn udp(b: &[u8], port: u16, state: &mut Option<Quic>) -> Answer {
    if state.is_some() || quic::is_long_header(b) {
        // Unknown versions pass too: the server refuses them, and the client
        // starts again with one we know.
        let hello = state.get_or_insert_default().add(b);
        return client_hello(&hello, "quic");
    }
    if b.len() < 4 {
        return Answer::Nothing;
    }
    let texts: [(&[u8], &'static str); 9] = [
        (b"REGISTER sip:", "sip"),
        (b"INVITE sip:", "sip"),
        (b"OPTIONS sip:", "sip"),
        (b"SUBSCRIBE sip:", "sip"),
        (b"d1:ad2:id20:", "bittorrent"),
        (b"d1:rd2:id20:", "bittorrent"),
        (b"d1:q", "bittorrent"),
        (b"\x16\xfe\xff", "dtls"),
        (b"\x16\xfe\xfd", "dtls"),
    ];
    if let Some((_, id)) = texts.iter().find(|(t, _)| b.starts_with(t)) {
        return found(id);
    }
    let len = b.len();
    if be32(b, 4) == Some(0x2112_a442) && len >= 20 && b[0] < 0x40 {
        found("stun")
    } else if len == 148 && b[..4] == [1, 0, 0, 0] {
        found("wireguard")
    } else if is_dns(b) {
        found("dns")
    } else if len >= 48 && port == 123 && [1, 3].contains(&(b[0] & 7)) {
        found("ntp")
    } else if len >= 28 && (port == 500 || port == 4500) && [0x10, 0x20].contains(b.get(if port == 500 { 17 } else { 21 }).unwrap_or(&0)) {
        found("ike")
    } else if len >= 14 && [0x38, 0x50].contains(&b[0]) && b[9..].iter().take(1).all(|n| *n == 0) {
        found("openvpn")
    } else if b[0] == 0x30 && [161, 162].contains(&port) {
        found("snmp")
    } else if b[0] == b'<' && b[1].is_ascii_digit() && b[..len.min(5)].contains(&b'>') {
        found("syslog")
    } else if port == 69 && b[0] == 0 && [1, 2].contains(&b[1]) {
        found("tftp")
    } else if port == 88 && [0x6a, 0x6c].contains(&b[0]) {
        found("kerberos")
    } else {
        Answer::Nothing
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::apps::quic::tests::initial;

    /// A TLS greeting, without the record around it.
    pub fn hello(name: Option<&str>, padding: usize) -> Vec<u8> {
        let part = |kind: u16, body: Vec<u8>| [&kind.to_be_bytes()[..], &(body.len() as u16).to_be_bytes(), &body].concat();
        let mut ext = part(0xff01, vec![0; padding]);
        if let Some(n) = name {
            let len = n.len() as u16;
            ext.extend(part(0, [&(len + 3).to_be_bytes()[..], &[0], &len.to_be_bytes(), n.as_bytes()].concat()));
        }
        let mut b = vec![3; 34];
        b.extend([4, 1, 2, 3, 4, 0, 2, 0x13, 1, 1, 0]);
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        [&(b.len() as u32 | 1 << 24).to_be_bytes()[..], &b].concat()
    }

    pub fn record(b: &[u8]) -> Vec<u8> {
        [&[0x16, 3, 1][..], &(b.len() as u16).to_be_bytes(), b].concat()
    }

    fn packet(protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut b = vec![0x45, 0];
        b.extend((20 + body.len() as u16).to_be_bytes());
        b.extend([0, 0, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        [b, body.to_vec()].concat()
    }

    fn segment(seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut b = vec![4, 0, 1, 0xbb];
        b.extend(seq.to_be_bytes());
        b.extend([0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
        packet(6, &[b, data.to_vec()].concat())
    }

    fn datagram(port: u16, data: &[u8]) -> Vec<u8> {
        packet(17, &[&[4, 0][..], &port.to_be_bytes(), &[0; 4], data].concat())
    }

    fn is(protocol: &'static str, host: &str) -> Option<Found> {
        Some(Found { protocol, host: (!host.is_empty()).then(|| host.into()) })
    }

    #[test]
    fn greeting_in_pieces() {
        let b = record(&hello(Some("Www.Example.com"), 2000));
        let mut s = Stream::default();
        // The sequence number passes its end.
        let start = u32::MAX - 100;
        assert_eq!(s.add(&segment(start, 2, b""), true), None);
        assert_eq!(s.add(&segment(9, 0x12, b""), false), None);
        assert_eq!(s.add(&segment(start.wrapping_add(1401), 0x10, &b[1400..]), true), None, "the second one first");
        assert_eq!(s.add(&segment(start.wrapping_add(1), 0x10, &b[..1000]), true), None);
        assert_eq!(s.add(&segment(start.wrapping_add(1), 0x10, &b[..1400]), true), is("ssl", "www.example.com"));
        // Several records.
        let h = hello(Some("a.example"), 0);
        let both = [record(&h[..10]), record(&h[10..])].concat();
        for n in 1..both.len() {
            assert_eq!(tcp(&both[..n], b""), Answer::More, "{n}");
        }
        assert_eq!(tcp(&both, b""), Answer::Found(is("ssl", "a.example").unwrap()));
        assert_eq!(tcp(&record(&hello(None, 5)), b""), found("ssl"));
    }

    #[test]
    fn protocols_on_tcp() {
        for (client, server, want) in [
            (&b"GET / HTTP/1.1\r\nAccept: */*\r\nhOST: Example.com:8080\r\n\r\n"[..], &b""[..], is("http", "example.com")),
            (b"GET / HTTP/1.0\r\n\r\n", b"", is("http", "")),
            (b"CONNECT www.example.com:443 HTTP/1.1\r\n", b"", is("http_proxy", "www.example.com")),
            (b"GET / HTTP/1.1\r\nHost: exa", b"", None),
            (b"GE", b"", None),
            (b"GET lost\r\n", b"", is("unknown_tcp", "")),
            (b"OPTIONS rtsp://x RTSP/1.0\r\n", b"", is("rtsp", "")),
            (b"", b"SSH-2.0-x", is("ssh", "")),
            (b"SSH-2.0-x", b"", is("ssh", "")),
            (b"", b"220 mail.example.com", None),
            (b"EHLO x\r\n", b"220 mail.example.com", is("smtp", "")),
            (b"USER anonymous\r\n", b"220 hello", is("ftp", "")),
            (b"a1 LOGIN x y\r\n", b"* OK ready", is("imap", "")),
            (b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0\x03\0\0\0", b"", is("rdp", "")),
            (b"\0\0\0\x40\xfeSMB@\0", b"", is("smb", "")),
            (b"\0\0\0\x08\x04\xd2\x16\x2f", b"", is("postgresql", "")),
            (b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\0\x80\0", b"", is("ldap", "")),
            (b"\x13BitTorrent protocol\0\0", b"", is("bittorrent", "")),
            (b"something else", b"", is("unknown_tcp", "")),
            (b"hi", b"", None),
        ] {
            let mut s = Stream::default();
            let mut got = None;
            if !server.is_empty() {
                got = s.add(&segment(1, 0x18, server), false);
            }
            if !client.is_empty() {
                got = got.or_else(|| s.add(&segment(1, 0x18, client), true));
            }
            assert_eq!(got, want, "{:?}", String::from_utf8_lossy(client));
        }
        let mut s = Stream::default();
        let endless = (0..30).find_map(|n| s.add(&segment(n, 0x18, b"."), false).map(|f| (n, f.protocol)));
        assert_eq!(endless, Some((11, "unknown_tcp")), "a server that talks alone");
    }

    #[test]
    fn protocols_on_udp() {
        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03www\x07example\x03com\0\0\x01\0\x01";
        let mut ntp = [0; 48];
        ntp[0] = 0x23;
        let mut wireguard = [0; 148];
        wireguard[0] = 1;
        for (port, data, want) in [
            (53, &query[..], "dns"),
            (5353, &query[..20], "unknown_udp"),
            (123, &ntp[..], "ntp"),
            (9999, &ntp, "unknown_udp"),
            (51820, &wireguard, "wireguard"),
            (3478, b"\0\x01\0\0\x21\x12\xa4\x42abcdefghijkl", "stun"),
            (514, b"<13>hello", "syslog"),
            (1, b"", "unknown_udp"),
        ] {
            assert_eq!(Stream::default().add(&datagram(port, data), true), is(want, ""), "{port}");
        }
        assert_eq!(Stream::default().add(&packet(1, &[8, 0]), true), is("ping", ""));
        assert_eq!(Stream::default().add(&packet(47, &[8, 0]), true), is("other_ip", ""));
    }

    #[test]
    fn quic_in_pieces() {
        let h = hello(Some("video.example.com"), 1500);
        let mut s = Stream::default();
        let mut unknown = initial(0, &[5; 8], 0, &[(0, &h[..100])]);
        unknown[4] = 0x1a;
        assert_eq!(s.add(&datagram(443, &unknown), true), None, "a version nobody knows");
        assert_eq!(s.add(&datagram(443, &initial(0, &[6; 8], 0, &[(900, &h[900..])])), true), None);
        assert_eq!(s.add(&datagram(443, b"answer"), false), None);
        assert_eq!(
            s.add(&datagram(443, &initial(0, &[6; 8], 1, &[(500, &h[500..900]), (0, &h[..500])])), true),
            is("quic", "video.example.com")
        );
        let mut s = Stream::default();
        let never = (0..30).find_map(|n| s.add(&datagram(443, &unknown), true).map(|f| (n, f.protocol)));
        assert_eq!(never, Some((11, "unknown_udp")));
    }

    #[test]
    fn quic_of_a_real_client() {
        // The start of a connection by curl with ngtcp2.
        let packets: [&[u8]; 2] = [include_bytes!("../../tests/data/quic-1.bin"), include_bytes!("../../tests/data/quic-2.bin")];
        for order in [[0, 1], [1, 0]] {
            let mut s = Stream::default();
            assert_eq!(s.add(&datagram(443, packets[order[0]]), true), None);
            assert_eq!(s.add(&datagram(443, packets[order[1]]), true), is("quic", "www.youtube.com"), "{order:?}");
        }
    }

    #[test]
    fn damaged_packets() {
        let mut all = vec![
            segment(1, 2, b""),
            segment(1, 0x18, &record(&hello(Some("a.example"), 9))),
            datagram(53, b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x3f"),
        ];
        all.push(datagram(443, &initial(1, &[5; 8], 0, &[(0, &hello(Some("a.example"), 9))])));
        for p in all {
            for n in 0..p.len() {
                Stream::default().add(&p[..n], true);
            }
            let mut p = p;
            for n in 0..p.len() {
                for bad in [0, 0x7f, 0xff] {
                    let old = std::mem::replace(&mut p[n], bad);
                    Stream::default().add(&p, true);
                    p[n] = old;
                }
            }
        }
    }
}
