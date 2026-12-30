//! OSPF, by FRR. Only the active firewall of a pair takes part.

use crate::model::*;
use serde::Serialize;
use serde_json::Value;
use std::{fmt::Write, net::Ipv4Addr};

const DEAD_SECONDS: u16 = 40;

/// The settings of ospfd. They contain the password.
pub fn settings(c: &Config, password: &str) -> Option<String> {
    let id = c.router_id()?;
    let mut o = format!("frr defaults traditional\nhostname {}\nlog stdout informational\n", c.hostname);
    for i in &c.ospf_interfaces {
        let dead = i.dead_seconds.unwrap_or(DEAD_SECONDS);
        let _ = write!(
            o,
            "interface {}\n ip ospf area {}\n ip ospf hello-interval {}\n ip ospf dead-interval {dead}\n",
            i.interface,
            i.area,
            dead / 4
        );
        if let Some(cost) = i.cost {
            let _ = writeln!(o, " ip ospf cost {cost}");
        }
        if i.passive {
            o.push_str(" ip ospf passive\n");
        }
        if c.tunnel(&i.interface).is_some() {
            o.push_str(" ip ospf network point-to-point\n");
        }
        if c.ospf.authenticate {
            let _ = write!(o, " ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 {password}\n");
        }
        o.push_str("exit\n");
    }
    // Routes of management interfaces are nobody's business.
    for (n, i) in c.ports().filter(|i| i.zone.is_some()).enumerate() {
        let _ = write!(o, "route-map zones permit {}\n match interface {}\nexit\n", n + 1, i.name);
    }
    let _ = write!(o, "router ospf\n ospf router-id {id}\n");
    if c.ospf.announce_static {
        // Static routes, and those to the networks of VPN peers.
        o.push_str(" redistribute kernel route-map zones\n");
    }
    if c.ospf.announce_default {
        o.push_str(" default-information originate\n");
    }
    o.push_str("exit\n");
    Some(o)
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Neighbour {
    pub router: String,
    pub address: String,
    pub interface: String,
    pub state: String,
}

/// Reads `show ip ospf neighbor json`.
pub fn neighbours(v: &Value) -> Vec<Neighbour> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let all = v["neighbors"].as_object().into_iter().flatten();
    all.flat_map(|(router, list)| list.as_array().into_iter().flatten().map(move |n| (router, n)))
        .map(|(router, n)| Neighbour {
            router: router.clone(),
            address: text(&n["ifaceAddress"]),
            // "eth1:10.1.0.1"
            interface: text(&n["ifaceName"]).split(':').next().unwrap_or_default().into(),
            state: text(&n["nbrState"]),
        })
        .collect()
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Learned {
    pub destination: String,
    pub gateways: Vec<String>,
}

/// Reads the routes that `ip -j route` shows.
pub fn routes(v: &Value) -> Vec<Learned> {
    let hop = |r: &Value| {
        let part = |k: &str| r[k].as_str().map(String::from);
        [part("gateway"), part("dev")].into_iter().flatten().collect::<Vec<_>>().join(" ")
    };
    v.as_array()
        .into_iter()
        .flatten()
        .map(|r| Learned {
            destination: r["dst"].as_str().unwrap_or_default().into(),
            gateways: r["nexthops"].as_array().map_or_else(|| vec![hop(r)], |all| all.iter().map(hop).collect()),
        })
        .collect()
}

impl Config {
    /// Missing when OSPF is off.
    pub fn router_id(&self) -> Option<Ipv4Addr> {
        let has_address = |i: &OspfInterface| self.ports().find(|p| p.name == i.interface)?.address;
        let first = self.ospf_interfaces.iter().find_map(has_address);
        if self.ospf_interfaces.is_empty() { None } else { self.ospf.router_id.or(first.map(|a| a.addr)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn texts() {
        let c: Config = serde_json::from_value(json!({
            "hostname": "fw1",
            "zones": [{"id": "lan", "name": "LAN"}],
            "interfaces": [{"name": "eth0", "mode": "dhcp"}, {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24"}],
            "ospf": {"announce_static": true, "announce_default": true, "authenticate": true},
            "ospf_interfaces": [{"interface": "eth1", "area": "0.0.0.0", "cost": 5, "dead_seconds": 4}]
        }))
        .unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let s = settings(&c, "secret").unwrap();
        for want in [
            "interface eth1\n ip ospf area 0.0.0.0\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n ip ospf cost 5\n",
            "md5 secret\n",
            "match interface eth1\n",
            "router-id 10.1.0.1\n redistribute kernel route-map zones\n default-information originate\n",
        ] {
            assert!(s.contains(want), "{want} in\n{s}");
        }
        assert!(!s.contains("eth0"), "{s}");
        assert_eq!(settings(&Config::empty("fw".parse().unwrap()), ""), None);
    }

    #[test]
    fn states() {
        let v = json!({"neighbors": {"10.0.0.2": [{"nbrState": "Full/DR", "ifaceAddress": "10.1.0.2", "ifaceName": "eth1:10.1.0.1"}]}});
        let n = neighbours(&v);
        assert_eq!((n[0].interface.as_str(), n[0].state.as_str(), n.len()), ("eth1", "Full/DR", 1));
        let r = routes(&json!([
            {"dst": "10.5.0.0/16", "gateway": "10.1.0.2", "dev": "eth1"},
            {"dst": "10.6.0.0/16", "nexthops": [{"gateway": "10.1.0.2", "dev": "eth1"}, {"dev": "wg0"}]}
        ]));
        assert_eq!(r[1].gateways, ["10.1.0.2 eth1", "wg0"]);
    }
}
