//! Settings of the programs that make two firewalls one: keepalived decides
//! which is active, conntrackd copies the session table to the other.
//!
//! Only the active firewall has the addresses and routes of the zones.
//! keepalived sets them, so this works without phoenixd.

use crate::{model::*, nft::SESSION_PORT};
use std::{collections::HashSet, fmt::Write, fs, path::Path};

/// Files that keepalived watches, in the directory [`DIR`]. Their numbers are
/// added to the priority.
pub const DIR: &str = "/run/phoenix/ha";
/// Not 0 on the active firewall, so the other never takes over without need.
/// `phoenix-role` writes it when keepalived changes its mind.
pub const ACTIVE: &str = "active";
/// Written by [`suspend`].
pub const SUSPENDED: &str = "suspended";
/// Not 0: never become active, because the other one is, although the link is
/// silent.
pub const HOLD: &str = "hold";

/// Firewall 1 wins when nothing else decides. The bonus of the active one is
/// 20, so losing a link or being suspended must cost more.
const PRIORITY: [u8; 2] = [102, 100];
const LINK_LOST: i32 = -30;
const SUSPENSION: i32 = -60;

pub fn is_set(dir: &Path, name: &str) -> bool {
    fs::read_to_string(dir.join(name)).is_ok_and(|s| !matches!(s.trim(), "" | "0"))
}

fn set(dir: &Path, name: &str, value: i32) -> Result<(), String> {
    // In place, because keepalived watches this file.
    fs::write(dir.join(name), format!("{value}\n")).map_err(|e| format!("{name}: {e}"))
}

/// Leaves the work to the other firewall, if it is there.
pub fn suspend(dir: &Path, on: bool) -> Result<(), String> {
    set(dir, SUSPENDED, if on { SUSPENSION } else { 0 })
}

pub fn hold(dir: &Path, on: bool) -> Result<(), String> {
    if is_set(dir, HOLD) == on { Ok(()) } else { set(dir, HOLD, on.into()) }
}

/// Creates the files that keepalived expects.
pub fn prepare(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for name in [ACTIVE, SUSPENDED, HOLD] {
        if !dir.join(name).exists() {
            set(dir, name, 0)?;
        }
    }
    Ok(())
}

/// `c` is as this firewall sees it, see [`Config::local`]. Adapters in
/// `missing` cannot be named.
pub fn keepalived(c: &Config, node: u8, missing: &HashSet<Nic>, dir: &Path, notify: &str) -> Option<String> {
    let link = c.ha_link()?;
    let (own, peer) = (link.address?, link.second_address?);
    let priority = PRIORITY[usize::from(node == 2)];
    let zoned: Vec<_> = c.interfaces.iter().filter(|i| i.zone.is_some() && !missing.contains(&i.name)).collect();

    let mut o = format!(
        "global_defs {{\n  router_id {}\n  vrrp_garp_master_delay 1\n  vrrp_garp_master_refresh 60\n  \
         script_user root\n  enable_script_security\n}}\n",
        c.hostname
    );
    for (name, weight) in [(ACTIVE, 1), (SUSPENDED, 1), (HOLD, 0)] {
        let _ = write!(o, "track_file {name} {{\n  file {}\n  weight {weight}\n}}\n", dir.join(name).display());
    }
    // The addresses are "excluded" from the messages, because keepalived does
    // not listen to a peer with other addresses, and during a commit they
    // differ.
    let _ = write!(
        o,
        "vrrp_instance phoenix {{\n  state BACKUP\n  interface {}\n  dont_track_primary\n  virtual_router_id 51\n  \
         priority {priority}\n  advert_int 1\n  unicast_src_ip {}\n  unicast_peer {{\n    {}\n  }}\n  \
         track_file {{\n    {ACTIVE}\n    {SUSPENDED}\n    {HOLD}\n  }}\n  notify {notify}\n  no_virtual_ipaddress\n",
        link.name, own.addr, peer.addr
    );
    let mut block = |name: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            let _ = write!(o, "  {name} {{\n    {}\n  }}\n", lines.join("\n    "));
        }
    };
    block("track_interface", zoned.iter().map(|i| format!("{} weight {LINK_LOST}", i.name)).collect());
    let with_address = || zoned.iter().filter_map(|i| Some((&i.name, i.address?)));
    block("virtual_ipaddress_excluded", with_address().map(|(nic, a)| format!("{a} dev {nic} no_track")).collect());
    let routes = with_address().flat_map(|(nic, a)| {
        c.routes.iter().filter(move |r| a.range().contains(r.gateway)).map(move |r| {
            let metric = r.metric.map(|m| format!(" metric {m}")).unwrap_or_default();
            format!("{} via {} dev {nic}{metric} no_track", r.destination, r.gateway)
        })
    });
    block("virtual_routes", routes.collect());
    o.push_str("}\n");
    Some(o)
}

pub fn conntrackd(c: &Config) -> Option<String> {
    let link = c.ha_link()?;
    let (own, peer) = (link.address?, link.second_address?);
    // Sessions of the firewall itself mean nothing to the other one.
    let ignore: String = c
        .interfaces
        .iter()
        .filter(|i| i.zone.is_none())
        .flat_map(|i| [i.address, i.second_address])
        .flatten()
        .map(|a| format!("      IPv4_address {}\n", a.addr))
        .collect();
    Some(format!(
        "Sync {{
  Mode FTFW {{
  }}
  UDP {{
    IPv4_address {}
    IPv4_Destination_Address {}
    Port {SESSION_PORT}
    Interface {}
    SndSocketBuffer 1249280
    RcvSocketBuffer 1249280
    Checksum on
  }}
}}
General {{
  HashSize 65536
  HashLimit 524288
  LogFile off
  Syslog off
  LockFile /run/phoenix-conntrackd/lock
  UNIX {{
    Path /run/phoenix-conntrackd/control
  }}
  NetlinkBufferSize 2097152
  NetlinkBufferSizeMaxGrowth 8388608
  Filter From Userspace {{
    Address Ignore {{
      IPv4_address 127.0.0.1
{ignore}    }}
  }}
}}
",
        own.addr, peer.addr, link.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn both_firewalls_agree() {
        let c: Config = serde_json::from_value(json!({
            "hostname": "fw1",
            "ha": {"link": "eth3", "second_hostname": "fw2"},
            "zones": [{"id": "lan", "name": "lan"}, {"id": "wan", "name": "wan"}],
            "interfaces": [
                {"name": "eth0", "mode": "dhcp"},
                {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24"},
                {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
                {"name": "eth3", "mode": "static", "address": "169.254.7.1/30", "second_address": "169.254.7.2/30"}
            ],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254", "metric": 5}]
        }))
        .unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let of = |node| keepalived(&c.local(node), node, &HashSet::new(), DIR.as_ref(), "/bin/role").unwrap();
        let (one, two) = (of(1), of(2));
        for (text, own, peer, name, priority) in [(&one, 1, 2, "fw1", 102), (&two, 2, 1, "fw2", 100)] {
            for want in [
                format!("unicast_src_ip 169.254.7.{own}\n"),
                format!("unicast_peer {{\n    169.254.7.{peer}\n"),
                format!("router_id {name}\n"),
                format!("priority {priority}\n"),
                "10.1.0.1/24 dev eth1 no_track\n".into(),
                "0.0.0.0/0 via 198.51.100.254 dev eth2 metric 5 no_track\n".into(),
                "eth2 weight -30\n".into(),
            ] {
                assert!(text.contains(&want), "{want} in\n{text}");
            }
        }
        let without = keepalived(&c, 1, &["eth2".parse().unwrap()].into(), DIR.as_ref(), "x").unwrap();
        assert!(!without.contains("eth2"), "{without}");
        assert!(conntrackd(&c.local(2)).unwrap().contains("IPv4_Destination_Address 169.254.7.1\n"));
        assert_eq!(conntrackd(&Config::empty("fw".parse().unwrap())), None);
    }

    #[test]
    fn files() {
        let d = tempfile::tempdir().unwrap();
        assert!(!is_set(d.path(), ACTIVE));
        prepare(d.path()).unwrap();
        suspend(d.path(), true).unwrap();
        prepare(d.path()).unwrap();
        assert!(is_set(d.path(), SUSPENDED) && !is_set(d.path(), ACTIVE));
        hold(d.path(), true).unwrap();
        assert!(is_set(d.path(), HOLD));
    }
}
