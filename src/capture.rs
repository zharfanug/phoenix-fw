//! Packet capture. It is streamed to the administrator while it runs, so it
//! needs no space on the disk and ends when nobody listens any more.

use crate::model::Protocol;
use axum::body::{Body, Bytes};
use futures_util::stream;
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::{Semaphore, TryAcquireError},
    time::{Instant, timeout_at},
};

pub const MAX_SECONDS: u64 = 600;
const MAX_BYTES: usize = 100 << 20;
static RUNNING: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub interface: String,
    pub host: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub protocol: Option<Protocol>,
    #[serde(default = "minute")]
    pub seconds: u64,
}

fn minute() -> u64 {
    60
}

/// The filter for tcpdump. Without the last part, a capture on the way to the
/// administrator would capture itself, over and over.
fn filter(r: &Request, client: SocketAddr) -> String {
    let mut parts = Vec::new();
    parts.extend(r.protocol.map(|p| match p {
        Protocol::Tcp => "tcp".to_string(),
        Protocol::Udp => "udp".into(),
        Protocol::Icmp => "icmp".into(),
    }));
    parts.extend(r.host.map(|h| format!("host {h}")));
    parts.extend(r.port.map(|p| format!("port {p}")));
    parts.push(format!("not (host {} and tcp port {})", client.ip(), client.port()));
    parts.join(" and ")
}

/// Starts a capture and returns it in pcap form. The caller has checked that
/// the interface exists.
pub fn start(r: &Request, client: SocketAddr) -> Result<Body, String> {
    let permit = RUNNING.try_acquire().map_err(|e| match e {
        TryAcquireError::NoPermits => "two captures are already running",
        TryAcquireError::Closed => "captures are off",
    })?;
    let mut child = Command::new("tcpdump")
        .args(["-n", "-U", "-w", "-", "-i", &r.interface, &filter(r, client)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("tcpdump: {e}"))?;
    let out = child.stdout.take().ok_or("tcpdump has no output")?;
    let end = Instant::now() + Duration::from_secs(r.seconds);
    // The child and the permit live as long as the stream.
    let state = (out, MAX_BYTES, child, permit);
    Ok(Body::from_stream(stream::unfold(state, move |(mut out, left, child, permit)| async move {
        let mut b = vec![0; left.min(64 << 10)];
        match timeout_at(end, out.read(&mut b)).await {
            Ok(Ok(n)) if n > 0 => {
                b.truncate(n);
                Some((Ok::<_, std::convert::Infallible>(Bytes::from(b)), (out, left - n, child, permit)))
            }
            _ => None,
        }
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters() {
        let f = |v| filter(&serde_json::from_value(v).unwrap(), "192.0.2.9:5000".parse().unwrap());
        assert_eq!(f(serde_json::json!({"interface": "eth1"})), "not (host 192.0.2.9 and tcp port 5000)");
        assert_eq!(
            f(serde_json::json!({"interface": "eth1", "host": "10.0.0.1", "port": 53, "protocol": "udp"})),
            "udp and host 10.0.0.1 and port 53 and not (host 192.0.2.9 and tcp port 5000)"
        );
    }
}
