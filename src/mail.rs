//! Sends alerts by email.
//!
//! One thread sends. Alerts that come together, or while the server does not
//! answer, go out as one message.

use crate::{
    accounts::random_text,
    model::{Config, Mail, MailSecurity},
    store::now,
    syslog::timestamp,
    tls,
};
use base64::{Engine, prelude::BASE64_STANDARD};
use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::Duration,
};

const PATIENCE: Duration = Duration::from_secs(20);
/// Until a message is tried again.
const RETRY: Duration = Duration::from_secs(60);
/// Lines kept for a server that does not answer. Later ones are dropped.
const MAX_LINES: usize = 500;

#[derive(Default)]
struct State {
    hostname: String,
    settings: Mail,
    password: String,
    lines: Vec<String>,
    error: Option<String>,
    running: bool,
}

#[derive(Default)]
pub struct Mailer(Arc<(Mutex<State>, Condvar)>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Mailer {
    /// Follows the running configuration.
    pub fn configure(&self, c: &Config, password: &str) {
        let mut s = lock(&self.0.0);
        s.hostname = c.hostname.to_string();
        if s.settings != c.email || s.password != password {
            (s.settings, s.password, s.error) = (c.email.clone(), password.into(), None);
            if s.settings.server.is_none() {
                s.lines.clear();
            }
            self.0.1.notify_all();
        }
    }

    /// Why the last message could not be sent.
    pub fn error(&self) -> Option<String> {
        lock(&self.0.0).error.clone()
    }

    /// Never waits.
    pub fn send(&self, time: u64, lines: impl IntoIterator<Item = String>) {
        let mut s = lock(&self.0.0);
        if s.settings.server.is_none() {
            return;
        }
        for l in lines {
            if s.lines.len() < MAX_LINES {
                s.lines.push(format!("{}  {l}", timestamp(time)));
            }
        }
        if !s.lines.is_empty() && !s.running {
            s.running = true;
            let shared = self.0.clone();
            thread::spawn(move || work(&shared));
        }
        self.0.1.notify_all();
    }
}

fn work((state, news): &(Mutex<State>, Condvar)) {
    let mut s = lock(state);
    loop {
        if s.lines.is_empty() {
            s = news.wait(s).unwrap_or_else(PoisonError::into_inner);
            continue;
        }
        let count = s.lines.len();
        let subject = if count == 1 { s.lines[0].split_once("  ").map_or("", |(_, l)| l).to_string() } else { format!("{count} alerts") };
        let (settings, password, host) = (s.settings.clone(), s.password.clone(), s.hostname.clone());
        let text = s.lines.join("\n");
        drop(s);
        let result = send(&settings, &password, &host, &subject, &text);
        s = lock(state);
        if s.settings != settings || s.password != password {
            continue;
        }
        match result {
            Ok(()) => {
                s.error = None;
                let sent = count.min(s.lines.len());
                s.lines.drain(..sent);
            }
            Err(e) => {
                s.error = Some(e);
                // New alerts do not hurry it, new settings do.
                let same = |s: &mut State| s.settings == settings && s.password == password;
                s = news.wait_timeout_while(s, RETRY, same).unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

struct Session(BufReader<Box<dyn Stream>>);

impl Session {
    /// Sends a line and wants an answer that starts with this digit.
    fn say(&mut self, line: &str, want: char) -> Result<String, String> {
        let shown = line.split(' ').next().unwrap_or_default().to_string();
        let io = |e: io::Error| format!("{shown}: {e}");
        if !line.is_empty() {
            let s = self.0.get_mut();
            s.write_all(format!("{line}\r\n").as_bytes()).and_then(|()| s.flush()).map_err(io)?;
        }
        let mut all = String::new();
        loop {
            let mut one = Vec::new();
            self.0.by_ref().take(4096).read_until(b'\n', &mut one).map_err(io)?;
            let one = String::from_utf8_lossy(&one).into_owned();
            if one.len() < 4 || all.len() > 64 << 10 {
                return Err("the server does not speak SMTP".into());
            }
            all += &one;
            // The last line has no dash after the number.
            if one.as_bytes()[3] != b'-' {
                break;
            }
        }
        if all.starts_with(want) { Ok(all) } else { Err(format!("the server answers: {}", all.trim_end())) }
    }
}

fn secure(tcp: TcpStream, host: &str, ca: &str) -> Result<Box<dyn Stream>, String> {
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(ClientConnection::new(tls::client(ca)?, name).map_err(|e| e.to_string())?, tcp);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).map_err(|e| e.to_string())?;
    }
    Ok(Box::new(s))
}

/// Sends one message to everyone in the settings.
pub fn send(e: &Mail, password: &str, hostname: &str, subject: &str, text: &str) -> Result<(), String> {
    let server = e.server.as_ref().ok_or("no mail server is set")?;
    let from = e.from.as_ref().ok_or("no sender is set")?;
    let host = server.host.to_string();
    let port = server.port.unwrap_or(match e.security {
        MailSecurity::Tls => 465,
        MailSecurity::Starttls => 587,
        MailSecurity::None => 25,
    });
    let found = (host.as_str(), port).to_socket_addrs().map_err(|_| format!("{host} is not found in DNS"))?;
    let to = found.into_iter().find(SocketAddr::is_ipv4).ok_or_else(|| format!("{host} has no IPv4 address"))?;
    let tcp = TcpStream::connect_timeout(&to, PATIENCE).map_err(|e| format!("{host}: {e}"))?;
    tcp.set_read_timeout(Some(PATIENCE)).and_then(|()| tcp.set_write_timeout(Some(PATIENCE))).map_err(|e| e.to_string())?;
    let hello = format!("EHLO {hostname}");

    let mut s;
    if e.security == MailSecurity::Tls {
        s = Session(BufReader::new(secure(tcp, &host, &e.ca)?));
        s.say("", '2')?;
    } else {
        s = Session(BufReader::new(Box::new(tcp.try_clone().map_err(|e| e.to_string())?)));
        s.say("", '2')?;
        if e.security == MailSecurity::Starttls {
            s.say(&hello, '2')?;
            s.say("STARTTLS", '2')?;
            // Whatever came before the encryption is not to be trusted.
            if !s.0.buffer().is_empty() {
                return Err("the server sent too much before the encryption".into());
            }
            s = Session(BufReader::new(secure(tcp, &host, &e.ca)?));
        }
    }
    s.say(&hello, '2')?;
    if !e.user.is_empty() {
        let login = BASE64_STANDARD.encode(format!("\0{}\0{password}", e.user));
        s.say(&format!("AUTH PLAIN {login}"), '2')?;
    }
    s.say(&format!("MAIL FROM:<{from}>"), '2')?;
    for to in &e.to {
        s.say(&format!("RCPT TO:<{to}>"), '2')?;
    }
    s.say("DATA", '3')?;
    s.say(&format!("{}\r\n.", message(e, hostname, subject, text)), '2')?;
    // It has the message, so an error here does not matter.
    let _ = s.say("QUIT", '2');
    Ok(())
}

/// The time as mail wants it: `31 Dec 2026 23:59:59 +0000`.
fn date(seconds: u64) -> String {
    let t = timestamp(seconds);
    let names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = t[5..7].parse::<usize>().map_or("", |m| names[m - 1]);
    format!("{} {month} {} {} +0000", &t[8..10], &t[..4], &t[11..19])
}

/// Everything that is not fixed is encoded, so it can neither add headers nor
/// end the message.
fn message(e: &Mail, hostname: &str, subject: &str, text: &str) -> String {
    let subject: String = subject.chars().take(150).collect();
    // An encoded word has at most 75 characters.
    let words: Vec<_> = format!("[{hostname}] {subject}")
        .chars()
        .collect::<Vec<_>>()
        .chunks(11)
        .map(|c| format!("=?UTF-8?B?{}?=", BASE64_STANDARD.encode(c.iter().collect::<String>())))
        .collect();
    let body = BASE64_STANDARD.encode(format!("{}\n\n{hostname}\n", text));
    let body: Vec<_> = body.as_bytes().chunks(76).map(String::from_utf8_lossy).collect();
    let to: Vec<_> = e.to.iter().map(|t| format!("<{t}>")).collect();
    let from = e.from.as_ref().map(ToString::to_string).unwrap_or_default();
    [
        format!("Date: {}", date(now())),
        format!("Message-ID: <{}@{hostname}>", random_text()),
        format!("From: Phoenix FW <{from}>"),
        format!("To: {}", to.join(",\r\n ")),
        format!("Subject: {}", words.join("\r\n ")),
        "Auto-Submitted: auto-generated".into(),
        "MIME-Version: 1.0".into(),
        "Content-Type: text/plain; charset=utf-8".into(),
        "Content-Transfer-Encoding: base64".into(),
        String::new(),
        body.join("\r\n"),
    ]
    .join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{net::TcpListener, sync::mpsc, time::Instant};

    /// Takes one message and returns what the client said.
    fn server(s: impl Read + Write, first: bool) -> Vec<String> {
        let mut s = BufReader::new(s);
        let mut said = Vec::new();
        let mut data = false;
        if first {
            s.get_mut().write_all(b"220 mail.example.com\r\n").unwrap();
        }
        loop {
            let mut line = String::new();
            if s.read_line(&mut line).unwrap_or(0) == 0 {
                return said;
            }
            let line = line.trim_end().to_string();
            let answer = match line.split([' ', ':']).next().unwrap() {
                "." => {
                    data = false;
                    "250 ok"
                }
                _ if data => "",
                "EHLO" => "250-mail.example.com\r\n250 AUTH PLAIN",
                "AUTH" => "235 welcome",
                "DATA" => {
                    data = true;
                    "354 go on"
                }
                "STARTTLS" => "220 go on",
                "RCPT" if line.contains("nobody") => "550 no such user",
                "QUIT" => "221 bye",
                _ => "250 ok",
            };
            let stop = line == "STARTTLS";
            said.push(line);
            if !answer.is_empty() {
                s.get_mut().write_all(format!("{answer}\r\n").as_bytes()).unwrap();
            }
            if stop {
                return said;
            }
        }
    }

    fn settings(port: u16, security: &str, ca: &str) -> Mail {
        serde_json::from_value(json!({
            "server": format!("localhost:{port}"), "security": security, "ca": ca, "user": if security == "none" { "" } else { "fw" },
            "from": "fw@example.com", "to": ["a@example.com", "b@example.com"]
        }))
        .unwrap()
    }

    fn decode(said: &[String]) -> (String, String) {
        let text = |s: &str| String::from_utf8(BASE64_STANDARD.decode(s).unwrap()).unwrap();
        let from = said.iter().position(|l| l.starts_with("Subject:")).unwrap();
        let words = said[from..].iter().take_while(|l| l.contains("=?UTF-8?B?"));
        let subject = words.map(|l| text(l.split("?B?").nth(1).unwrap().trim_end_matches("?="))).collect();
        let body = said.iter().skip_while(|l| !l.is_empty()).take_while(|l| *l != ".").map(String::as_str).collect::<String>();
        (subject, text(&body))
    }

    #[test]
    fn encrypted() {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap();
        let config = Arc::new(config.with_no_client_auth().with_single_cert(vec![made.cert.der().clone()], key).unwrap());
        for security in ["tls", "starttls"] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let config = config.clone();
            let thread = thread::spawn(move || {
                let mut tcp = l.accept().unwrap().0;
                if security == "starttls" {
                    assert_eq!(server(&mut tcp, true), ["EHLO fw1", "STARTTLS"], "no password before the encryption");
                }
                server(StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), tcp), security == "tls")
            });
            let subject = "Größe\r\nBcc: x@example.com, and a long text that needs more than one encoded word";
            send(&settings(port, security, &made.cert.pem()), "secret", "fw1", subject, "one\n.\ntwo").unwrap();
            let said = thread.join().unwrap();
            assert_eq!(said[1], format!("AUTH PLAIN {}", BASE64_STANDARD.encode("\0fw\0secret")));
            assert_eq!(said[2..6], ["MAIL FROM:<fw@example.com>", "RCPT TO:<a@example.com>", "RCPT TO:<b@example.com>", "DATA"]);
            assert_eq!(decode(&said), (format!("[fw1] {subject}"), "one\n.\ntwo\n\nfw1\n".into()));
            assert!(!said.iter().any(|l| l.starts_with("Bcc")) && said.iter().all(|l| l.len() <= 78), "{said:?}");
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || server(l.accept().unwrap().0, true));
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap().cert.pem();
        assert!(send(&settings(port, "starttls", &other), "secret", "fw1", "x", "x").is_err());
    }

    #[test]
    fn refused_and_later() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (to, from) = mpsc::channel();
        thread::spawn(move || {
            for s in l.incoming() {
                to.send(server(s.unwrap(), true)).unwrap();
            }
        });
        let mut c = Config::empty("fw1".parse().unwrap());
        let m = Mailer::default();
        m.configure(&c, "");
        m.send(0, ["nobody wants it".into()]);
        c.email = settings(port, "none", "");
        c.email.to = vec!["nobody@example.com".parse().unwrap()];
        m.configure(&c, "");
        m.send(0, ["first".into()]);
        let end = Instant::now() + Duration::from_secs(10);
        while m.error().is_none() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(m.error().unwrap(), "the server answers: 550 no such user");
        from.recv().unwrap();
        m.send(0, ["second".into()]);
        // New settings do not wait for the next try.
        c.email.to = vec!["a@example.com".parse().unwrap()];
        m.configure(&c, "");
        let said = from.recv_timeout(Duration::from_secs(10)).unwrap();
        let (subject, text) = decode(&said);
        assert_eq!(subject, "[fw1] 2 alerts");
        assert_eq!(text, "1970-01-01T00:00:00Z  first\n1970-01-01T00:00:00Z  second\n\nfw1\n");
    }

    #[test]
    fn dates() {
        assert_eq!(date(1_798_761_599), "31 Dec 2026 23:59:59 +0000");
    }
}
