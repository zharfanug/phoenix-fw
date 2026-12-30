//! Devices that people connect by themselves, through the VPN portal.
//!
//! They are not part of the configuration: people add them without a commit.

use crate::{
    directory::{self, Error},
    model::*,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr};

/// The portal has a port of its own, so networks can reach it without
/// reaching the administration.
pub const PORT: u16 = 4443;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    /// Name of the account, see [`crate::accounts::User::account_name`].
    pub owner: String,
    pub name: String,
    pub public_key: PublicKey,
    pub address: Ipv4Addr,
    pub created: u64,
    /// The owner may not use the VPN any more.
    pub blocked: bool,
}

/// The name of a device must fit into the name of a peer.
pub fn check_name(name: &str) -> Result<(), String> {
    let good = name.len() <= 24 && name.parse::<Name>().is_ok();
    if good { Ok(()) } else { Err("a name has up to 24 letters, digits, spaces, dots or dashes".into()) }
}

fn of(c: &Config) -> Option<&Tunnel> {
    let name = c.portal.tunnel.as_ref()?;
    c.tunnels.iter().find(|t| t.name == *name)
}

fn is_free(c: &Config, t: &Tunnel, ip: Ipv4Addr) -> bool {
    let net = t.address.range();
    let of_peer = c.peers.iter().filter(|p| p.tunnel == t.name).flat_map(|p| &p.networks).any(|n| n.range().contains(ip));
    net.contains(ip) && ![net.first, net.last, t.address.addr].contains(&ip) && !of_peer
}

/// An address for one more device.
pub fn free_address(c: &Config, devices: &[Device]) -> Result<Ipv4Addr, String> {
    let t = of(c).ok_or("the VPN portal is off")?;
    let used: BTreeSet<_> = devices.iter().map(|d| d.address).collect();
    let net = t.address.range();
    (net.first.to_bits()..=net.last.to_bits())
        .map(Ipv4Addr::from)
        .find(|ip| is_free(c, t, *ip) && !used.contains(ip))
        .ok_or_else(|| "no address is left for another device".into())
}

/// Whether a device can connect with this configuration. Its network may have
/// changed, or a peer may have taken its address.
pub fn works(c: &Config, d: &Device) -> bool {
    !d.blocked && of(c).is_some_and(|t| is_free(c, t, d.address))
}

/// The configuration with the devices as peers.
pub fn with_devices(c: &Config, devices: &[Device]) -> Config {
    let mut out = c.clone();
    let Some(t) = of(c) else { return out };
    for d in devices.iter().filter(|d| works(c, d)) {
        if c.peers.iter().any(|p| p.tunnel == t.name && !p.disabled && p.public_key == d.public_key) {
            continue;
        }
        let owner = d.owner.strip_prefix("ldap:").unwrap_or(&d.owner);
        let (Ok(id), Ok(name)) = (format!("device_{}", d.id).parse(), format!("{owner} - {}", d.name).parse()) else { continue };
        out.peers.push(Peer {
            id,
            name,
            tunnel: t.name.clone(),
            disabled: false,
            public_key: d.public_key.clone(),
            endpoint: None,
            networks: vec![Cidr { addr: d.address, len: 32 }],
            keepalive: None,
        });
    }
    out
}

/// Asks the directory whether these people still have a role. `None` when it
/// did not answer: then nothing changes.
pub async fn may_connect(c: &Config, secret: &str, owner: &str) -> Option<bool> {
    if c.ldap.servers.is_empty() {
        return Some(false);
    }
    match directory::find(&c.ldap, secret, owner.strip_prefix("ldap:")?, None).await {
        Ok(f) => Some(directory::role(&f.groups, &c.ldap_groups).is_some()),
        Err(Error::WrongLogin) => Some(false),
        Err(Error::Failed(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEYS: [&str; 2] = ["xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0="];

    fn device(id: &str, key: &str, address: &str) -> Device {
        Device {
            id: id.into(),
            owner: "ldap:bob".into(),
            name: "Phone".into(),
            public_key: key.parse().unwrap(),
            address: address.parse().unwrap(),
            created: 1,
            blocked: false,
        }
    }

    #[test]
    fn addresses_and_peers() {
        let mut c: Config = serde_json::from_value(json!({
            "hostname": "fw1",
            "zones": [{"id": "vpn", "name": "VPN"}],
            "tunnels": [{"name": "wg0", "zone": "vpn", "address": "10.8.0.1/29", "port": 51820}],
            "peers": [{"id": "a", "name": "Branch", "tunnel": "wg0", "public_key": KEYS[0], "networks": ["10.8.0.2/32"]}],
            "portal": {"tunnel": "wg0", "endpoint": "vpn.example.com"}
        }))
        .unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let mut all = Vec::new();
        for want in 3..=6 {
            let ip = free_address(&c, &all).unwrap();
            assert_eq!(ip.octets()[3], want);
            all.push(device(&want.to_string(), KEYS[1], &ip.to_string()));
        }
        assert!(free_address(&c, &all).is_err());

        let mut some = vec![device("x", KEYS[1], "10.8.0.3")];
        let peers = with_devices(&c, &some).peers;
        assert_eq!((peers.len(), peers[1].name.to_string().as_str()), (2, "bob - Phone"));
        assert_eq!(with_devices(&c, &some).problems(), Vec::<String>::new());
        some[0].blocked = true;
        assert_eq!(with_devices(&c, &some).peers.len(), 1);
        some[0] = device("x", KEYS[1], "10.8.0.2");
        assert_eq!(with_devices(&c, &some).peers.len(), 1, "a peer has this address");
        some[0] = device("x", KEYS[0], "10.8.0.3");
        assert_eq!(with_devices(&c, &some).peers.len(), 1, "a peer has this key");
        c.portal.tunnel = None;
        assert_eq!(with_devices(&c, &[device("x", KEYS[1], "10.8.0.3")]).peers.len(), 1);
    }
}
