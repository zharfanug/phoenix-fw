//! WireGuard tunnels.
//!
//! Only the active firewall of a pair has them up. `phoenix-role` switches
//! them with the two batch files, so this works without phoenixd.

use crate::model::*;
use aws_lc_rs::agreement::{PrivateKey, X25519};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::Serialize;
use std::{
    collections::HashMap,
    fmt::Write,
    net::{Ipv4Addr, SocketAddrV4, ToSocketAddrs},
};

pub const DEFAULT_PORT: u16 = 51820;
/// WireGuard renews its keys every two minutes. After this time the other end
/// is gone, or has nothing to say.
const SILENT_SECONDS: u64 = 180;
/// Marks our routes, so a change can remove the old ones.
const ROUTES: &str = "proto 99";

pub fn new_key() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system has no random source");
    BASE64_STANDARD.encode(b)
}

/// What peers must enter to reach whoever has this private key.
pub fn public_key(private: &str) -> Result<String, String> {
    let bad = || "the WireGuard key is damaged".to_string();
    let key = PrivateKey::from_private_key(&X25519, &BASE64_STANDARD.decode(private).map_err(|_| bad())?).map_err(|_| bad())?;
    Ok(BASE64_STANDARD.encode(key.compute_public_key().map_err(|_| bad())?))
}

fn peers<'a>(c: &'a Config, t: &'a Tunnel) -> impl Iterator<Item = &'a Peer> {
    c.peers.iter().filter(|p| p.tunnel == t.name && !p.disabled)
}

fn port(e: &HostPort) -> u16 {
    e.port.unwrap_or(DEFAULT_PORT)
}

/// Settings for `wg syncconf`. Endpoints with a name are missing: they are set
/// later, because a name that cannot be resolved must not stop the others.
pub fn settings(c: &Config, t: &Tunnel, private: &str) -> String {
    let mut o = format!("[Interface]\nPrivateKey = {private}\nListenPort = {}\n", t.port);
    for p in peers(c, t) {
        // OSPF finds out what is behind the only peer.
        let open = c.ospf_interfaces.iter().any(|i| i.interface == t.name.nic() && !i.passive);
        let networks: Vec<_> = if open { vec!["0.0.0.0/0".into()] } else { p.networks.iter().map(Cidr::to_string).collect() };
        let _ = write!(o, "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\n", p.public_key, networks.join(", "));
        if let Some((e, ip)) = p.endpoint.as_ref().and_then(|e| Some((e, e.host.to_string().parse::<Ipv4Addr>().ok()?))) {
            let _ = writeln!(o, "Endpoint = {ip}:{}", port(e));
        }
        if let Some(k) = p.keepalive {
            let _ = writeln!(o, "PersistentKeepalive = {k}");
        }
    }
    o
}

/// Commands for `ip -batch` that bring all tunnels up.
pub fn up(c: &Config) -> String {
    let mut o = String::new();
    for t in &c.tunnels {
        let n = &t.name;
        let _ = write!(
            o,
            "addr flush dev {n}\naddr add {} dev {n}\nlink set {n} mtu {} up\nroute flush dev {n} {ROUTES}\n",
            t.address,
            t.mtu()
        );
        let own = t.address.range();
        for net in peers(c, t).flat_map(|p| &p.networks).filter(|x| !own.covers(x.range())) {
            let _ = writeln!(o, "route replace {net} dev {n} {ROUTES}");
        }
    }
    o
}

pub fn down(c: &Config) -> String {
    c.tunnels.iter().map(|t| format!("addr flush dev {0}\nlink set {0} down\n", t.name)).collect()
}

/// What the kernel knows about a peer.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    pub endpoint: Option<String>,
    /// Zero: never.
    pub handshake: u64,
    pub received: u64,
    pub sent: u64,
}

/// Reads `wg show all dump`, by tunnel and public key.
pub fn read_dump(text: &str) -> HashMap<(String, String), Seen> {
    let peer = |l: &str| {
        // tunnel, public key, preshared key, endpoint, networks, handshake,
        // received, sent, keepalive. The line of the tunnel itself is shorter.
        let f: Vec<_> = l.split('\t').collect();
        let [tunnel, key, _, endpoint, _, handshake, received, sent, _] = f[..] else { return None };
        let number = |s: &str| s.parse().unwrap_or(0);
        let endpoint = (endpoint != "(none)").then(|| endpoint.to_string());
        let seen = Seen { endpoint, handshake: number(handshake), received: number(received), sent: number(sent) };
        Some(((tunnel.to_string(), key.to_string()), seen))
    };
    text.lines().filter_map(peer).collect()
}

/// One peer for the monitor. Nothing here is secret.
#[derive(Debug, PartialEq, Serialize)]
pub struct Status {
    pub name: String,
    pub tunnel: String,
    pub endpoint: Option<String>,
    pub connected: bool,
    pub handshake: u64,
    pub received: u64,
    pub sent: u64,
}

pub fn status(c: &Config, dump: &HashMap<(String, String), Seen>, now: u64) -> Vec<Status> {
    let one = |p: &Peer| {
        let s = dump.get(&(p.tunnel.to_string(), p.public_key.to_string())).cloned();
        let s = s.unwrap_or(Seen { endpoint: None, handshake: 0, received: 0, sent: 0 });
        Status {
            name: p.name.to_string(),
            tunnel: p.tunnel.to_string(),
            endpoint: s.endpoint,
            connected: now.saturating_sub(s.handshake) <= SILENT_SECONDS,
            handshake: s.handshake,
            received: s.received,
            sent: s.sent,
        }
    };
    c.peers.iter().filter(|p| !p.disabled).map(one).collect()
}

/// Looks up the names of peers that are silent, and returns endpoints to set:
/// tunnel, public key and address. Slow, so never call it with a lock.
pub fn lost_names(c: &Config, dump: &HashMap<(String, String), Seen>, now: u64) -> Vec<(String, String, SocketAddrV4)> {
    let silent = |p: &&Peer| {
        let seen = dump.get(&(p.tunnel.to_string(), p.public_key.to_string()));
        !p.disabled && seen.is_some_and(|s| now.saturating_sub(s.handshake) > SILENT_SECONDS)
    };
    let find = |p: &Peer| {
        let e = p.endpoint.as_ref()?;
        if e.host.to_string().parse::<Ipv4Addr>().is_ok() {
            return None;
        }
        let all = (e.host.to_string(), port(e)).to_socket_addrs().ok()?;
        let a = all.into_iter().find_map(|a| if let std::net::SocketAddr::V4(a) = a { Some(a) } else { None })?;
        Some((p.tunnel.to_string(), p.public_key.to_string(), a))
    };
    c.peers.iter().filter(silent).filter_map(find).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn config() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw1",
            "zones": [{"id": "vpn", "name": "VPN"}],
            "tunnels": [{"name": "wg0", "zone": "vpn", "address": "10.8.0.1/24", "port": 51820}],
            "peers": [
                {"id": "a", "name": "Branch", "tunnel": "wg0", "public_key": KEY, "endpoint": "198.51.100.7", "networks": ["10.8.0.2/32", "10.2.0.0/16"], "keepalive": 25},
                {"id": "b", "name": "By name", "tunnel": "wg0", "public_key": "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=", "endpoint": "localhost:7", "networks": ["10.8.0.3/32"]},
                {"id": "c", "name": "Off", "tunnel": "wg0", "disabled": true, "public_key": KEY, "networks": ["10.2.0.0/16"]}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn keys() {
        // From RFC 7748, section 6.1.
        let private: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&"77076d0a7318a57d3c16c17251b26645510bc9feb0f4ef4b6c0ee3a2d1b1f9c5"[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert!(public_key(&BASE64_STANDARD.encode(private)).unwrap().parse::<PublicKey>().is_ok());
        assert_ne!(new_key(), new_key());
        assert!(public_key("x").is_err());
    }

    #[test]
    fn texts() {
        let c = config();
        assert_eq!(c.problems(), Vec::<String>::new());
        let s = settings(&c, &c.tunnels[0], "secret");
        assert!(s.contains("AllowedIPs = 10.8.0.2/32, 10.2.0.0/16\nEndpoint = 198.51.100.7:51820\nPersistentKeepalive = 25\n"), "{s}");
        assert!(!s.contains("localhost") && s.matches("[Peer]").count() == 2, "{s}");
        let u = up(&c);
        assert!(u.contains("addr add 10.8.0.1/24 dev wg0\n") && u.contains("route replace 10.2.0.0/16 dev wg0"), "{u}");
        assert!(!u.contains("10.8.0.2"), "inside the network of the tunnel: {u}");
    }

    #[test]
    fn peers_seen() {
        let dump = read_dump(&format!(
            "wg0\tprivate\tpublic\t51820\toff\nwg0\t{KEY}\t(none)\t192.0.2.1:5\t10.8.0.2/32\t1000\t7\t8\toff\n\
             wg0\tTrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=\t(none)\t(none)\t10.8.0.3/32\t0\t0\t0\toff\n"
        ));
        let s = status(&config(), &dump, 1100);
        assert_eq!(s.iter().map(|x| (x.connected, x.received)).collect::<Vec<_>>(), [(true, 7), (false, 0)]);
        let lost = lost_names(&config(), &dump, 2000);
        assert_eq!(lost.iter().map(|x| x.2.to_string()).collect::<Vec<_>>(), ["127.0.0.1:7"], "only names are looked up");
    }
}
