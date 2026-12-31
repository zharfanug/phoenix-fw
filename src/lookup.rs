//! Policy test: what the rules would do with a new session, without sending
//! anything. It follows the ruleset that [`crate::nft`] writes, and
//! `tests/packets.rs` compares the two with real packets.

use crate::{apps::Known, devices, model::*, nft::expand, proxy};
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    net::Ipv4Addr,
};

#[derive(Clone, Debug)]
pub struct Question {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: Protocol,
    /// Destination port, for TCP and UDP.
    pub port: Option<u16>,
    /// What the session turns out to be. Needed if a rule asks for it.
    pub app: Option<Known>,
}

/// Where the kernel sends packets for an address.
#[derive(Clone, Debug, PartialEq)]
pub struct Hop {
    pub interface: String,
    /// The address belongs to the firewall.
    pub local: bool,
    /// Address of the firewall on that way.
    pub own: Option<Ipv4Addr>,
}

/// What decided.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Rule(Name),
    /// Both sides are in the same zone.
    SameZone,
    /// No rule matched.
    Default,
    /// One side is an interface without a zone.
    Management,
    /// The destination is the firewall, so the interface settings count.
    Firewall,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Answer {
    pub action: Action,
    pub reason: Reason,
    pub from: Side,
    pub to: Side,
    pub destination_nat: Option<Nat>,
    pub source_nat: Option<Nat>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Side {
    pub interface: String,
    pub zone: Option<Name>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Nat {
    pub rule: Name,
    pub address: Option<Ipv4Addr>,
    pub port: Option<u16>,
}

struct Lookup<'a> {
    c: &'a Config,
    members: &'a HashMap<Id, BTreeSet<Ipv4Addr>>,
    lists: &'a HashMap<Id, Vec<Range>>,
    q: Question,
}

/// `members` are the current addresses of MAC objects, `lists` the content of
/// lists from the web.
pub fn answer(
    c: &Config,
    members: &HashMap<Id, BTreeSet<Ipv4Addr>>,
    lists: &HashMap<Id, Vec<Range>>,
    q: Question,
    route: impl Fn(Ipv4Addr) -> Result<Hop, String>,
) -> Result<Answer, String> {
    match (q.protocol, q.port) {
        (Protocol::Icmp, Some(_)) => return Err("ICMP has no ports".into()),
        (Protocol::Tcp | Protocol::Udp, None | Some(0)) => return Err("a port is needed".into()),
        _ => {}
    }
    let l = Lookup { c, members, lists, q };
    // Packets are only accepted where their source is routed to.
    let input = route(l.q.source)?;
    if input.local {
        return Err("the source is the firewall itself, rules do not apply to it".into());
    }
    let input = input.interface;
    let nat = || c.nat.iter().filter(|x| !x.disabled);

    let dnat = nat().find(|x| x.dnat.is_some() && l.zone(&x.from, &input) && l.rest(&x.source, &x.destination, &x.services));
    let destination_nat = dnat.map(|x| Nat { rule: x.name.clone(), address: x.dnat, port: x.dnat_port });
    let output = route(dnat.and_then(|x| x.dnat).unwrap_or(l.q.destination))?;
    let done = |action, reason, source_nat| Answer {
        action,
        reason,
        from: l.side(&input),
        to: l.side(&output.interface),
        destination_nat: destination_nat.clone(),
        source_nat,
    };
    if output.local {
        let port = dnat.and_then(|x| x.dnat_port).or(l.q.port);
        let action = if l.reaches_firewall(&input, port) { Action::Allow } else { Action::Deny };
        return Ok(done(action, Reason::Firewall, None));
    }
    let output_nic = &output.interface;
    let (Some(from), Some(to)) = (l.zone_of(&input), l.zone_of(output_nic)) else {
        return Ok(done(Action::Deny, Reason::Management, None));
    };
    let mut candidates = c
        .policy
        .iter()
        .filter(|x| !x.disabled && l.zone(&x.from, &input) && l.zone(&x.to, output_nic) && l.rest(&x.source, &x.destination, &x.services));
    let rule = match &l.q.app {
        Some(app) => candidates.find(|x| app.meets(x)),
        None => candidates.next(),
    };
    if let Some(x) = rule.filter(|x| l.q.app.is_none() && x.looks_inside()) {
        return Err(format!("rule \"{}\" asks for the application: give a host name or an application", x.name));
    }
    let (action, reason) = match rule {
        Some(x) => (x.action, Reason::Rule(x.name.clone())),
        None if from == to => (Action::Allow, Reason::SameZone),
        None => (Action::Deny, Reason::Default),
    };
    let snat = nat().find(|x| {
        x.snat.is_some() && l.zone(&x.from, &input) && l.zone(&x.to, output_nic) && l.rest(&x.source, &x.destination, &x.services)
    });
    let snat = snat.filter(|_| action == Action::Allow).map(|x| {
        let address = match x.snat {
            Some(Snat::Fixed(a)) => Some(a),
            _ => output.own,
        };
        Nat { rule: x.name.clone(), address, port: None }
    });
    Ok(done(action, reason, snat))
}

impl Lookup<'_> {
    fn zone_of(&self, nic: &str) -> Option<&Id> {
        self.c.ports().find(|i| i.name.to_string() == nic)?.zone
    }

    fn side(&self, nic: &str) -> Side {
        let zone = self.zone_of(nic).and_then(|id| self.c.zones.iter().find(|z| z.id == *id));
        Side { interface: nic.into(), zone: zone.map(|z| z.name.clone()) }
    }

    fn zone(&self, m: &Match, nic: &str) -> bool {
        *m == Match::Any || self.zone_of(nic).is_some_and(|z| m.ids().contains(z))
    }

    /// Everything but the zones. Rules see what the client sent, before NAT.
    fn rest(&self, source: &Match, destination: &Match, services: &Match) -> bool {
        self.address(source, self.q.source) && self.address(destination, self.q.destination) && self.service(services)
    }

    fn address(&self, m: &Match, ip: Ipv4Addr) -> bool {
        let Match::Only(ids) = m else { return true };
        let ids = expand(ids, &self.c.address_groups);
        self.c.addresses.iter().filter(|a| ids.contains(&a.id)).any(|a| match &a.value {
            AddressValue::Network(r) | AddressValue::Range(r) => r.contains(ip),
            AddressValue::Mac(_) => self.members.get(&a.id).is_some_and(|m| m.contains(&ip)),
            AddressValue::List(_) => self.lists.get(&a.id).is_some_and(|l| l.iter().any(|r| r.contains(ip))),
        })
    }

    fn service(&self, m: &Match) -> bool {
        let Match::Only(ids) = m else { return true };
        let ids = expand(ids, &self.c.service_groups);
        self.c.services.iter().filter(|s| ids.contains(&s.id) && s.protocol == self.q.protocol).any(|s| match (&s.ports, self.q.port) {
            (Some(ports), Some(p)) => ports.contains(p),
            (Some(_), None) => false,
            (None, _) => true,
        })
    }

    fn reaches_firewall(&self, nic: &str, port: Option<u16>) -> bool {
        let Some(i) = self.c.ports().find(|i| i.name.to_string() == nic) else { return false };
        let web = [(Protocol::Tcp, Some(80)), (Protocol::Tcp, Some(443)), (Protocol::Udp, Some(443))].contains(&(self.q.protocol, port));
        if web && proxy::is_on(self.c) && self.c.proxy.interfaces.contains(&i.name) {
            return true;
        }
        i.allow.iter().any(|s| match s {
            LocalService::Ping => self.q.protocol == Protocol::Icmp,
            LocalService::Https => (self.q.protocol, port) == (Protocol::Tcp, Some(443)),
            LocalService::Ssh => (self.q.protocol, port) == (Protocol::Tcp, Some(22)),
            LocalService::Dns => self.q.protocol != Protocol::Icmp && port == Some(53),
            LocalService::Dhcp => (self.q.protocol, port) == (Protocol::Udp, Some(67)),
            LocalService::Portal => self.c.portal.tunnel.is_some() && (self.q.protocol, port) == (Protocol::Tcp, Some(devices::PORT)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn config() -> Value {
        json!({
            "hostname": "fw",
            "zones": [{"id": "lan", "name": "LAN"}, {"id": "wan", "name": "WAN"}],
            "interfaces": [
                {"name": "eth0", "mode": "dhcp", "allow": ["https"]},
                {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping", "dns"]},
                {"name": "eth2", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"}
            ],
            "addresses": [
                {"id": "pc", "name": "PC", "type": "mac", "value": "00:50:56:00:00:01"},
                {"id": "me", "name": "Me", "type": "network", "value": "198.51.100.1"}
            ],
            "services": [{"id": "web", "name": "Web", "protocol": "tcp", "ports": "80,8000-8080"}, {"id": "ping", "name": "Ping", "protocol": "icmp"}],
            "policy": [
                {"id": "off", "name": "Off", "disabled": true, "from": ["any"], "to": ["any"], "source": ["any"], "destination": ["any"], "services": ["any"], "action": "deny"},
                {"id": "pc", "name": "PC out", "from": ["lan"], "to": ["wan"], "source": ["pc"], "destination": ["any"], "services": ["web", "ping"], "action": "allow"},
                {"id": "in", "name": "In", "from": ["wan"], "to": ["lan"], "source": ["any"], "destination": ["me"], "services": ["web"], "action": "reject"}
            ],
            "nat": [
                {"id": "in", "name": "Publish", "from": ["wan"], "to": ["any"], "source": ["any"], "destination": ["me"], "services": ["web"], "dnat": "10.1.0.9", "dnat_port": 81},
                {"id": "out", "name": "Hide", "from": ["lan"], "to": ["wan"], "source": ["any"], "destination": ["any"], "services": ["any"], "snat": "interface"}
            ]
        })
    }

    fn ask(source: &str, destination: &str, protocol: Protocol, port: Option<u16>) -> Result<Answer, String> {
        let members = HashMap::from([("pc".parse().unwrap(), BTreeSet::from(["10.1.0.5".parse().unwrap()]))]);
        let route = |ip: Ipv4Addr| {
            let (interface, own) = match ip.octets() {
                [10, 1, ..] => ("eth1", [10, 1, 0, 1]),
                [10, 0, ..] => ("eth0", [10, 0, 0, 1]),
                [203, ..] => return Err("no route".into()),
                _ => ("eth2", [198, 51, 100, 1]),
            };
            let own = Ipv4Addr::from(own);
            Ok(Hop { interface: if ip == own { "lo".into() } else { interface.into() }, local: ip == own, own: Some(own) })
        };
        let q = Question { source: source.parse().unwrap(), destination: destination.parse().unwrap(), protocol, port, app: None };
        answer(&serde_json::from_value(config()).unwrap(), &members, &HashMap::new(), q, route)
    }

    #[test]
    fn rules_with_applications() {
        let mut c = config();
        let any = json!(["any"]);
        c["policy"] = json!([
            {"id": "tube", "name": "No tube", "from": any, "to": any, "source": any, "destination": any, "services": ["web"], "apps": ["youtube"], "action": "deny"},
            {"id": "all", "name": "All", "from": any, "to": any, "source": any, "destination": any, "services": any, "action": "allow"}
        ]);
        let c: Config = serde_json::from_value(c).unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let classes = crate::apps::Classes::new(&c);
        let ask = |port, host: Option<&str>| {
            let own = Some([198, 51, 100, 1].into());
            let route = |ip: Ipv4Addr| Ok(Hop { interface: if ip.octets()[0] == 10 { "eth1" } else { "eth2" }.into(), local: false, own });
            let app = host.map(|h| classes.known("ssl", Some(h)));
            let q = Question {
                source: [10, 1, 0, 5].into(),
                destination: [192, 0, 2, 1].into(),
                protocol: Protocol::Tcp,
                port: Some(port),
                app,
            };
            answer(&c, &HashMap::new(), &HashMap::new(), q, route).map(|a| a.action)
        };
        assert_eq!(ask(80, Some("m.youtube.com")), Ok(Action::Deny));
        assert_eq!(ask(80, Some("example.com")), Ok(Action::Allow));
        assert!(ask(80, None).unwrap_err().contains("No tube"));
        assert_eq!(ask(443, None), Ok(Action::Allow), "that rule does not ask");
    }

    #[test]
    fn decisions() {
        use {Action::*, Protocol::*};
        let rule = |n: &str| Reason::Rule(n.parse().unwrap());
        for (source, destination, protocol, port, action, reason) in [
            ("10.1.0.5", "192.0.2.1", Tcp, Some(8001), Allow, rule("PC out")),
            ("10.1.0.5", "192.0.2.1", Icmp, None, Allow, rule("PC out")),
            ("10.1.0.5", "192.0.2.1", Tcp, Some(81), Deny, Reason::Default),
            ("10.1.0.5", "192.0.2.1", Udp, Some(80), Deny, Reason::Default),
            ("10.1.0.6", "192.0.2.1", Tcp, Some(80), Deny, Reason::Default),
            ("10.1.0.6", "10.1.0.7", Tcp, Some(5), Allow, Reason::SameZone),
            ("192.0.2.1", "198.51.100.1", Tcp, Some(80), Reject, rule("In")),
            ("10.0.0.9", "192.0.2.1", Tcp, Some(80), Deny, Reason::Management),
            ("10.1.0.5", "10.0.0.9", Tcp, Some(80), Deny, Reason::Management),
            ("10.0.0.9", "10.0.0.1", Tcp, Some(443), Allow, Reason::Firewall),
            ("10.1.0.5", "10.1.0.1", Tcp, Some(443), Deny, Reason::Firewall),
            ("10.1.0.5", "10.1.0.1", Udp, Some(53), Allow, Reason::Firewall),
            ("10.1.0.5", "10.1.0.1", Icmp, None, Allow, Reason::Firewall),
        ] {
            let a = ask(source, destination, protocol, port).unwrap();
            assert_eq!((a.action, a.reason), (action, reason), "{source} {destination} {protocol:?} {port:?}");
        }
    }

    #[test]
    fn translations_and_mistakes() {
        let out = ask("10.1.0.5", "192.0.2.1", Protocol::Tcp, Some(80)).unwrap();
        assert_eq!(out.source_nat.unwrap().address, Some([198, 51, 100, 1].into()));
        assert_eq!((out.from.interface.as_str(), out.to.zone.unwrap().to_string().as_str()), ("eth1", "WAN"));
        let blocked = ask("192.0.2.1", "198.51.100.1", Protocol::Tcp, Some(80)).unwrap();
        let nat = blocked.destination_nat.unwrap();
        assert_eq!((nat.address, nat.port), (Some([10, 1, 0, 9].into()), Some(81)));
        assert_eq!(blocked.source_nat, None);
        assert!(ask("203.0.113.1", "192.0.2.1", Protocol::Icmp, None).is_err(), "no route");
        assert!(ask("10.1.0.1", "192.0.2.1", Protocol::Icmp, None).is_err(), "from the firewall");
        assert!(ask("10.1.0.5", "192.0.2.1", Protocol::Icmp, Some(1)).is_err());
        assert!(ask("10.1.0.5", "192.0.2.1", Protocol::Tcp, None).is_err());
    }
}
