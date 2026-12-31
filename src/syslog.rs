//! Sends the audit log, alerts and optionally the traffic log to other servers.
//!
//! Messages follow RFC 5424 with a JSON object as text. Every server has its
//! own queue and thread, so one that is down never delays the others or us.

use crate::{
    model::{self, Config, HostPort, SyslogTransport},
    store::now,
    tls,
};
use rustix::net::sockopt;
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use serde::Serialize;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    thread,
    time::Duration,
};

/// Messages kept for a server that does not answer. Later ones are dropped.
const QUEUE: usize = 20_000;
const PATIENCE: Duration = Duration::from_secs(5);
/// How often an idle connection is checked.
const CHECK: Duration = Duration::from_secs(10);
/// A connection without answers is given up after this time.
const SILENCE: Duration = Duration::from_secs(30);
/// "local0", which has no meaning of its own.
const FACILITY: u8 = 16;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Severity {
    Warning = 4,
    Notice = 5,
    Info = 6,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    pub server: String,
    pub connected: bool,
    pub error: Option<String>,
    /// Messages lost because the queue was full.
    pub dropped: u64,
}

struct Output {
    queue: SyncSender<String>,
    status: Arc<Mutex<Status>>,
}

#[derive(Default)]
struct State {
    hostname: String,
    settings: model::Syslog,
    outputs: Vec<Output>,
}

#[derive(Default)]
pub struct Forwarder(Mutex<State>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Forwarder {
    /// Follows the running configuration. Call it after each commit.
    pub fn configure(&self, c: &Config) {
        let mut s = lock(&self.0);
        s.hostname = c.hostname.to_string();
        if s.settings != c.syslog {
            // Old threads send what they have and end.
            s.outputs = c.syslog.servers.iter().map(|server| output(server, &c.syslog)).collect();
            s.settings = c.syslog.clone();
        }
    }

    pub fn wants_traffic(&self) -> bool {
        let s = lock(&self.0);
        s.settings.traffic && !s.outputs.is_empty()
    }

    pub fn status(&self) -> Vec<Status> {
        lock(&self.0).outputs.iter().map(|o| lock(&o.status).clone()).collect()
    }

    /// Never waits.
    pub fn send(&self, kind: &str, severity: Severity, body: &impl Serialize) {
        let s = lock(&self.0);
        if s.outputs.is_empty() {
            return;
        }
        // JSON escapes control characters, so nobody can forge a line.
        let Ok(body) = serde_json::to_string(body) else { return };
        let line = format!("<{}>1 {} {} phoenixd - {kind} - {body}", FACILITY * 8 + severity as u8, timestamp(now()), s.hostname);
        for o in &s.outputs {
            if o.queue.try_send(line.clone()).is_err() {
                lock(&o.status).dropped += 1;
            }
        }
    }
}

fn output(server: &HostPort, settings: &model::Syslog) -> Output {
    let (queue, from) = sync_channel(QUEUE);
    let status = Arc::new(Mutex::new(Status { server: server.to_string(), ..Status::default() }));
    let (server, settings, shared) = (server.clone(), settings.clone(), status.clone());
    thread::spawn(move || deliver(&server, &settings, &from, &shared));
    Output { queue, status }
}

fn deliver(server: &HostPort, settings: &model::Syslog, from: &Receiver<String>, status: &Arc<Mutex<Status>>) {
    let mut link: Option<Link> = None;
    let mut waiting: Option<String> = None;
    let mut patience = Duration::ZERO;
    loop {
        if waiting.is_none() {
            match from.recv_timeout(patience) {
                Ok(line) => waiting = Some(line),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
        patience = CHECK;
        let mut go = || {
            if !link.as_mut().is_some_and(Link::alive) {
                link = Some(Link::open(server, settings)?);
            }
            match (&mut link, &waiting) {
                (Some(l), Some(line)) => l.send(line),
                _ => Ok(()),
            }
        };
        let result = go();
        let mut s = lock(status);
        s.connected = result.is_ok();
        s.error = result.err().map(|e| e.to_string());
        let failed = !s.connected;
        drop(s);
        if !failed {
            waiting = None;
            continue;
        }
        link = None;
        // Nobody else knows the status once the settings have changed.
        if Arc::strong_count(status) == 1 {
            return;
        }
        thread::sleep(PATIENCE);
    }
}

enum Link {
    Udp(UdpSocket),
    Tcp(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Link {
    fn open(server: &HostPort, settings: &model::Syslog) -> io::Result<Link> {
        let port = server.port.unwrap_or(if settings.transport == SyslogTransport::Tls { 6514 } else { 514 });
        let host = server.host.to_string();
        let found = (host.as_str(), port).to_socket_addrs().map_err(|_| io::Error::other(format!("{host} is not found in DNS")))?;
        let to = found.into_iter().find(SocketAddr::is_ipv4).ok_or_else(|| io::Error::other(format!("{host} has no IPv4 address")))?;
        if settings.transport == SyslogTransport::Udp {
            let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
            s.connect(to)?;
            return Ok(Link::Udp(s));
        }
        let tcp = TcpStream::connect_timeout(&to, PATIENCE)?;
        tcp.set_read_timeout(Some(PATIENCE))?;
        tcp.set_write_timeout(Some(PATIENCE))?;
        tcp.set_nodelay(true)?;
        // Notice a server that disappears without a word.
        sockopt::set_socket_keepalive(&tcp, true)?;
        sockopt::set_tcp_keepidle(&tcp, SILENCE)?;
        sockopt::set_tcp_user_timeout(&tcp, SILENCE.as_millis() as u32)?;
        if settings.transport == SyslogTransport::Tcp {
            return Ok(Link::Tcp(tcp));
        }
        let config = tls::client(&settings.ca).map_err(io::Error::other)?;
        let name = ServerName::try_from(host).map_err(io::Error::other)?;
        let mut s = StreamOwned::new(ClientConnection::new(config, name).map_err(io::Error::other)?, tcp);
        while s.conn.is_handshaking() {
            s.conn.complete_io(&mut s.sock)?;
        }
        Ok(Link::Tls(Box::new(s)))
    }

    /// Whether the server still listens. Otherwise the next message would
    /// disappear without an error.
    fn alive(&mut self) -> bool {
        let tcp = match self {
            Link::Udp(_) => return true,
            Link::Tcp(s) => &*s,
            Link::Tls(s) => &s.sock,
        };
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        // Servers send nothing of interest.
        let mut ignored = [0; 1024];
        let open = loop {
            let n = match self {
                Link::Udp(_) => return true,
                Link::Tcp(s) => s.read(&mut ignored),
                Link::Tls(s) => s.read(&mut ignored),
            };
            match n {
                Ok(0) => break false,
                Ok(_) => {}
                Err(e) => break e.kind() == ErrorKind::WouldBlock,
            }
        };
        let tcp = match self {
            Link::Udp(_) => return true,
            Link::Tcp(s) => &*s,
            Link::Tls(s) => &s.sock,
        };
        open && tcp.set_nonblocking(false).is_ok()
    }

    fn send(&mut self, line: &str) -> io::Result<()> {
        // The length in front separates messages in a stream (RFC 6587, 5425).
        let framed = || format!("{} {line}", line.len());
        match self {
            Link::Udp(s) => s.send(line.as_bytes()).map(drop),
            Link::Tcp(s) => s.write_all(framed().as_bytes()),
            Link::Tls(s) => s.write_all(framed().as_bytes()).and_then(|()| s.flush()),
        }
    }
}

/// UTC in the form of RFC 3339.
pub fn timestamp(seconds: u64) -> String {
    let (days, s) = (seconds / 86400, seconds % 86400);
    // Years start in March here, so the leap day comes last. An era is 400 years.
    let z = days + 719_468;
    let (era, day) = (z / 146_097, z % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let m = (5 * day + 2) / 153;
    let (month, date) = (if m < 10 { m + 3 } else { m - 9 }, day - (153 * m + 2) / 5 + 1);
    let year = era * 400 + year + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{net::TcpListener, time::Instant};

    #[test]
    fn dates() {
        for (n, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(timestamp(n), text);
        }
    }

    fn config(transport: &str, servers: &[SocketAddr], ca: &str) -> Config {
        let mut c = Config::empty("fw1".parse().unwrap());
        c.syslog = serde_json::from_value(json!({"servers": servers, "transport": transport, "ca": ca, "traffic": false})).unwrap();
        c
    }

    /// Reads one message with its length in front.
    fn message(s: &mut impl Read) -> String {
        let mut len = String::new();
        loop {
            let mut b = [0];
            s.read_exact(&mut b).unwrap();
            if b[0] == b' ' {
                break;
            }
            len.push(b[0].into());
        }
        let mut m = vec![0; len.parse().unwrap()];
        s.read_exact(&mut m).unwrap();
        String::from_utf8(m).unwrap()
    }

    fn wait(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !f() {
            assert!(Instant::now() < end, "{what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn udp() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(PATIENCE)).unwrap();
        let f = Forwarder::default();
        f.send("audit", Severity::Info, &"nobody listens yet");
        f.configure(&config("udp", &[server.local_addr().unwrap()], ""));
        f.send("audit", Severity::Warning, &json!({"user": "x\n<134>1 forged"}));
        let mut b = [0; 1000];
        let n = server.recv(&mut b).unwrap();
        let text = std::str::from_utf8(&b[..n]).unwrap();
        assert!(text.starts_with("<132>1 20"), "{text}");
        assert!(text.ends_with(r#"Z fw1 phoenixd - audit - {"user":"x\n<134>1 forged"}"#), "{text}");
    }

    #[test]
    fn tcp_comes_back() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let (address, dead) = (server.local_addr().unwrap(), TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap());
        let f = Forwarder::default();
        f.configure(&config("tcp", &[dead, address], ""));
        let send = |t: &str| f.send("audit", Severity::Info, &t);
        send("one");
        let mut s = server.accept().unwrap().0;
        assert!(message(&mut s).ends_with("\"one\""), "a dead server does not delay the others");
        wait("status", || f.status()[0].error.is_some() && f.status()[1].connected);

        // Nothing sent after the server went away is lost.
        drop((s, server));
        thread::sleep(Duration::from_millis(100));
        send("two");
        send("three");
        wait("the loss is noticed", || f.status()[1].error.is_some());
        let server = TcpListener::bind(address).unwrap();
        let mut s = server.accept().unwrap().0;
        assert!(message(&mut s).ends_with("\"two\""));
        assert!(message(&mut s).ends_with("\"three\""));

        for _ in 0..QUEUE + 5 {
            send("x");
        }
        assert!(f.status()[0].dropped > 0, "a full queue does not block");
        f.configure(&config("tcp", &[], ""));
        assert!(f.status().is_empty());
    }

    #[test]
    fn tls_checks_the_certificate() {
        let own = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::pki_types::PrivateKeyDer::try_from(own.signing_key.serialize_der()).unwrap();
        let c = rustls::ServerConfig::builder_with_provider(crypto).with_safe_default_protocol_versions().unwrap();
        let c = Arc::new(c.with_no_client_auth().with_single_cert(vec![own.cert.der().clone()], key).unwrap());
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let (tx, rx) = sync_channel(10);
        thread::spawn(move || {
            for s in server.incoming() {
                let mut s = StreamOwned::new(rustls::ServerConnection::new(c.clone()).unwrap(), s.unwrap());
                if s.conn.complete_io(&mut s.sock).is_ok() {
                    // One message for each connection.
                    tx.send(message(&mut s)).unwrap();
                    s.conn.send_close_notify();
                    let _ = s.conn.complete_io(&mut s.sock);
                }
            }
        });
        let f = Forwarder::default();
        f.configure(&config("tls", &[address], &other.cert.pem()));
        wait("refused", || f.status()[0].error.as_ref().is_some_and(|e| e.contains("certificate")));
        f.configure(&config("tls", &[address], &own.cert.pem()));
        for text in ["one", "two"] {
            f.send("audit", Severity::Info, &text);
            assert!(rx.recv_timeout(Duration::from_secs(20)).unwrap().ends_with(&format!("\"{text}\"")));
            thread::sleep(Duration::from_millis(200));
        }
    }
}
