//! Turns a configuration into an nftables ruleset.
//!
//! Security rules see addresses and ports as the client sent them, before NAT,
//! and the zones the packet really passes through.

use crate::{
    apps::{Classes, FROM_CLIENT, FROM_SERVER},
    guard,
    model::*,
    proxy,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write,
    net::Ipv4Addr,
};

/// NFLOG group that receives logged sessions.
pub const LOG_GROUP: u16 = 1;

/// Connections to the VPN portal.
const PORTAL: &str = "tcp dport 4443";

/// Marks of a session: its application is not known yet, or it was refused when
/// it was. Others have none.
const PENDING: u8 = 1;
pub(crate) const REFUSED: u32 = 2;

/// Port for the session table of the other firewall.
pub const SESSION_PORT: u16 = 3780;

/// Facts that are not configuration.
#[derive(Default)]
pub struct Live {
    /// Current addresses of MAC objects, by object id.
    pub members: HashMap<Id, BTreeSet<Ipv4Addr>>,
    /// Content of lists from the web, by object id.
    pub lists: HashMap<Id, Vec<Range>>,
    /// Sessions counted so far, by counter name. A commit keeps them.
    pub hits: HashMap<String, u64>,
    /// Attackers.
    pub blocked: BTreeSet<Range>,
    /// Adapters missing from this machine. The fast path cannot name them, and
    /// one missing adapter must not stop every rule from loading.
    pub missing: HashSet<Nic>,
}

/// Name of the nftables set that holds the addresses of a MAC object or a list.
pub fn dynamic_set(id: &Id) -> String {
    format!("dyn_{id}")
}

/// Renders a ruleset that replaces the previous one in a single step. The
/// configuration must have no [`Config::problems`].
pub fn render(c: &Config, live: &Live) -> String {
    let mut o = String::from(PREAMBLE);
    // Without such rules, packets never leave the kernel.
    let classes = (c.app_id.all || c.policy.iter().any(|r| !r.disabled && r.looks_inside())).then(|| Classes::new(c));
    let r = Renderer { c, classes };
    for a in &c.addresses {
        if matches!(a.value, AddressValue::List(_)) {
            let now = live.lists.get(&a.id).map(|l| elements(&l.iter().copied().collect())).unwrap_or_default();
            line(&mut o, format_args!("set {} {{ type ipv4_addr; flags interval;{now} }}", dynamic_set(&a.id)));
        }
        if matches!(a.value, AddressValue::Mac(_)) {
            let now = live.members.get(&a.id).filter(|m| !m.is_empty());
            let now = now.map(|m| format!(" elements = {{ {} }};", join(m))).unwrap_or_default();
            line(&mut o, format_args!("set {} {{ type ipv4_addr;{now} }}", dynamic_set(&a.id)));
        }
    }
    for name in c.policy.iter().map(|x| format!("rule_{}", x.id)).chain(["default_deny", "blocked", "limited"].map(Into::into)) {
        let n = live.hits.get(&name).unwrap_or(&0);
        line(&mut o, format_args!("counter {name} {{ packets {n} bytes 0 }}"));
    }
    let fast: Vec<_> = c.interfaces.iter().filter(|i| i.zone.is_some() && !live.missing.contains(&i.name)).map(|i| &i.name).collect();
    if !fast.is_empty() {
        line(&mut o, format_args!("flowtable fast {{ hook ingress priority filter; devices = {}; counter; }}", nics(&fast)));
    }
    r.guard(&mut o, &live.blocked);
    r.input(&mut o);
    r.forward(&mut o, !fast.is_empty());
    r.nat(&mut o);
    o.push_str("}\n");
    o
}

/// The empty table before `delete` makes the first load work too.
const PREAMBLE: &str = r#"table ip6 phoenix {}
delete table ip6 phoenix
table ip6 phoenix {
	chain input { type filter hook input priority filter; policy drop; iifname "lo" accept; }
	chain forward { type filter hook forward priority filter; policy drop; }
	chain output { type filter hook output priority filter; policy drop; oifname "lo" accept; }
}
table ip phoenix {}
delete table ip phoenix
table ip phoenix {
"#;

/// Set of those who scan ports.
pub const SCANNERS: &str = "scanners";
/// So many closed ports in a minute are a scan.
const SCAN: u32 = 20;

/// Whether the ruleset can block anyone.
pub fn has_zones(c: &Config) -> bool {
    c.ports().any(|i| i.zone.is_some())
}

struct Renderer<'a> {
    c: &'a Config,
    /// Only if a rule asks for applications.
    classes: Option<Classes>,
}

impl Renderer<'_> {
    /// Drops attackers before anything else looks at their packets, and those
    /// who start too much. Notices port scans.
    fn guard(&self, o: &mut String, blocked: &BTreeSet<Range>) {
        let zoned = self.zones("iifname", &Match::Only(self.c.zones.iter().map(|z| z.id.clone()).collect()));
        let Some(zoned) = zoned else { return };
        line(o, format_args!("set blocked {{ type ipv4_addr; flags interval;{} }}", elements(blocked)));
        line(o, format_args!("chain attackers {{\n\t\ttype filter hook prerouting priority raw;"));
        rule(o, &format!("{zoned}ip saddr @blocked counter name blocked drop"));
        line(o, format_args!("}}"));
        let x = &self.c.protection;
        let from = self.zones("iifname", &x.limited).map(|z| if z.is_empty() { zoned } else { z });
        let limits = x.new_sessions_per_second.is_some() || x.open_sessions.is_some();
        if limits || x.block_scans {
            let spared = elements(&guard::spared(self.c).into_iter().collect());
            line(o, format_args!("set spared {{ type ipv4_addr; flags interval;{spared} }}"));
        }
        if x.block_scans {
            // Many different ports that are closed. Each counts once a minute.
            line(o, format_args!("set tried {{ type ipv4_addr . inet_service; size 65535; flags dynamic, timeout; timeout 1m; }}"));
            line(o, format_args!("set tries {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout 5m; }}"));
            line(o, format_args!("set {SCANNERS} {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout 1h; }}"));
            line(o, format_args!("chain refused {{"));
            if let Some(from) = &from {
                rule(
                    o,
                    &format!(
                        "{from}ip saddr != @spared ip saddr . tcp dport != @tried add @tried {{ ip saddr . tcp dport }} \
                         add @tries {{ ip saddr limit rate over {SCAN}/minute burst {SCAN} packets }} add @{SCANNERS} {{ ip saddr }}"
                    ),
                );
            }
            line(o, format_args!("}}"));
        }
        let Some(from) = from.filter(|_| limits) else { return };
        line(o, format_args!("set starts {{ type ipv4_addr; size 65535; flags dynamic, timeout; timeout 10s; }}"));
        line(o, format_args!("set open {{ type ipv4_addr; size 65535; flags dynamic; }}"));
        line(o, format_args!("chain limit_source {{"));
        if let Some(n) = x.new_sessions_per_second {
            let burst = n.saturating_mul(2);
            rule(o, &format!("add @starts {{ ip saddr limit rate over {n}/second burst {burst} packets }} counter name limited drop"));
        }
        if let Some(n) = x.open_sessions {
            rule(o, &format!("add @open {{ ip saddr ct count over {n} }} counter name limited drop"));
        }
        line(o, format_args!("}}"));
        line(o, format_args!("chain limits {{\n\t\ttype filter hook prerouting priority mangle;"));
        rule(o, &format!("{from}ct state new ip saddr != @spared jump limit_source"));
        line(o, format_args!("}}"));
    }

    fn input(&self, o: &mut String) {
        line(o, format_args!("chain input {{\n\t\ttype filter hook input priority filter; policy drop;"));
        rule(o, "ct state established,related accept");
        rule(o, "ct state invalid drop");
        rule(o, "iifname \"lo\" accept");
        for i in &self.c.interfaces {
            if i.mode == Mode::Dhcp {
                rule(o, &format!("iifname \"{}\" udp sport 67 udp dport 68 accept", i.name));
            }
            if let Some(peer) = i.second_address.filter(|_| self.c.ha.link.is_some()) {
                // The other firewall fetches changes, and on the link it also
                // tells that it lives (VRRP) and which sessions it has.
                let from = format!("iifname \"{}\" ip saddr {}", i.name, peer.addr);
                rule(o, &format!("{from} tcp dport 443 accept"));
                if self.c.ha.link.as_ref() == Some(&i.name) {
                    rule(o, &format!("{from} ip protocol vrrp accept"));
                    rule(o, &format!("{from} udp dport {SESSION_PORT} accept"));
                }
            }
        }
        if proxy::is_on(self.c) {
            // Only what came to ports 80 and 443.
            let on = format!("iifname {} ct status dnat", nics(&self.c.proxy.interfaces));
            rule(o, &format!("{on} meta l4proto {{ tcp, udp }} th dport {{ {}, {} }} accept", proxy::HTTP, proxy::HTTPS));
        }
        for t in &self.c.tunnels {
            rule(o, &format!("udp dport {} accept", t.port));
        }
        for i in self.c.ospf_interfaces.iter().filter(|i| !i.passive) {
            // OSPF. Its name depends on the system.
            rule(o, &format!("iifname \"{}\" ip protocol 89 accept", i.interface));
        }
        for i in self.c.ports() {
            for s in i.allow.iter().filter(|s| **s != LocalService::Portal || self.c.portal.tunnel.is_some()) {
                let m = match s {
                    LocalService::Ping => "icmp type echo-request",
                    LocalService::Https => "tcp dport 443",
                    LocalService::Ssh => "tcp dport 22",
                    LocalService::Dns => "meta l4proto { tcp, udp } th dport 53",
                    LocalService::Dhcp => "udp dport 67",
                    LocalService::Portal => PORTAL,
                };
                rule(o, &format!("iifname \"{}\" {m} accept", i.name));
            }
        }
        self.notice(o, "");
        line(o, format_args!("}}"));
    }

    fn forward(&self, o: &mut String, fast: bool) {
        let looks = self.classes.is_some();
        // After an answer there is nothing to hide, so tell the client at once
        // instead of letting it wait.
        let (accept, refuse) = if looks {
            line(o, format_args!("chain refuse {{"));
            rule(o, "meta mark 0 drop");
            rule(o, &format!("ct mark set {REFUSED}"));
            rule(o, "meta l4proto tcp reject with tcp reset");
            rule(o, "reject with icmp type admin-prohibited");
            line(o, format_args!("}}"));
            ("ct mark set 0 accept", "goto refuse")
        } else {
            ("accept", "drop")
        };
        line(o, format_args!("chain forward {{\n\t\ttype filter hook forward priority filter; policy drop;"));
        let tunnels: Vec<_> = self.c.tunnels.iter().map(|t| t.name.nic()).collect();
        if fast {
            // The fast path does not know how to encrypt.
            let slow: String =
                ["iifname", "oifname"].iter().filter(|_| !tunnels.is_empty()).map(|s| format!("{s} != {} ", nics(&tunnels))).collect();
            let known = if looks { "ct mark 0 " } else { "" };
            rule(o, &format!("{slow}{known}ct state established meta l4proto {{ tcp, udp }} flow add @fast"));
        }
        for t in &self.c.tunnels {
            // Room for the encryption, for those who ignore "packet too big".
            for side in ["iifname", "oifname"] {
                rule(o, &format!("{side} \"{}\" tcp flags & (syn | rst) == syn tcp option maxseg size set {}", t.name, t.mtu() - 40));
            }
        }
        if let Some(c) = &self.classes {
            // A session goes to phoenixd until it is known. Then its packet
            // comes back with the class as mark and passes the rules below.
            rule(o, "ct state related accept");
            rule(o, &format!("ct mark {REFUSED} drop"));
            rule(o, &format!("ct mark {PENDING} meta mark 0 ct direction original queue to {FROM_CLIENT}"));
            rule(o, &format!("ct mark {PENDING} meta mark 0 queue to {FROM_SERVER}"));
            rule(o, "ct mark 0 ct state established accept");
            // A class of other rules, during a commit. The client tries again.
            rule(o, &format!("meta mark != 0 meta mark != {} drop", all_marks(c)));
        } else {
            rule(o, "ct state established,related accept");
        }
        rule(o, "ct state invalid drop");
        // Interfaces without a zone are for management, also when a rule says "any".
        let zoned: Vec<_> = self.c.ports().filter(|i| i.zone.is_some()).map(|i| i.name).collect();
        let deny = format!("counter name default_deny log prefix \"deny:default\" group {LOG_GROUP} {refuse}");
        for side in ["iifname", "oifname"] {
            let others = if zoned.is_empty() { String::new() } else { format!("{side} != {} ", nics(&zoned)) };
            rule(o, &format!("{others}{deny}"));
        }
        for x in self.c.policy.iter().filter(|x| !x.disabled) {
            let (word, verdict) = match x.action {
                Action::Allow => ("allow", accept),
                Action::Deny => ("deny", refuse),
                Action::Reject => ("reject", "reject with icmp type admin-prohibited"),
            };
            let log = if x.log { format!("log prefix \"{word}:{}\" group {LOG_GROUP} ", x.id) } else { String::new() };
            // Which classes it takes, or `None` if it need not know.
            let marks = match &self.classes {
                Some(c) if x.looks_inside() => Some(join(c.of(x))),
                Some(c) if self.c.app_id.all && x.action == Action::Allow => Some(all_marks(c)),
                _ => None,
            };
            for m in self.matches(&x.from, &x.to, &x.source, &x.destination, &x.services) {
                let class = match &marks {
                    None => String::new(),
                    Some(list) => {
                        rule(o, &format!("{m}meta mark 0 ct mark set {PENDING} queue to {FROM_CLIENT}"));
                        if list.is_empty() {
                            continue;
                        }
                        format!("meta mark {{ {list} }} ")
                    }
                };
                if x.action == Action::Reject && looks {
                    rule(o, &format!("{m}{class}meta mark != 0 counter name rule_{} {log}goto refuse", x.id));
                }
                if x.action != Action::Allow {
                    self.notice(o, &format!("{m}{class}"));
                }
                rule(o, &format!("{m}{class}counter name rule_{} {log}{verdict}", x.id));
            }
        }
        for z in &self.c.zones {
            let own = self.nics_in(&z.id);
            if !own.is_empty() {
                rule(o, &format!("iifname {0} oifname {0} {accept}", nics(&own)));
            }
        }
        self.notice(o, "");
        rule(o, &deny);
        line(o, format_args!("}}"));
    }

    /// Looks for port scans in what is about to be refused.
    fn notice(&self, o: &mut String, m: &str) {
        if self.c.protection.block_scans && has_zones(self.c) {
            rule(o, &format!("{m}tcp flags & (syn | ack) == syn jump refused"));
        }
    }

    fn nat(&self, o: &mut String) {
        let active = || self.c.nat.iter().filter(|x| !x.disabled);
        line(o, format_args!("chain prerouting {{\n\t\ttype nat hook prerouting priority dstnat;"));
        for x in active() {
            let Some(to) = x.dnat else { continue };
            let port = x.dnat_port.map(|p| format!(":{p}")).unwrap_or_default();
            for m in self.matches(&x.from, &Match::Any, &x.source, &x.destination, &x.services) {
                rule(o, &format!("{m}dnat to {to}{port}"));
            }
        }
        if proxy::is_on(self.c) {
            let on = format!("iifname {} fib daddr type local", nics(&self.c.proxy.interfaces));
            rule(o, &format!("{on} tcp dport 80 redirect to :{}", proxy::HTTP));
            rule(o, &format!("{on} meta l4proto {{ tcp, udp }} th dport 443 redirect to :{}", proxy::HTTPS));
        }
        line(o, format_args!("}}"));
        line(o, format_args!("chain postrouting {{\n\t\ttype nat hook postrouting priority srcnat;"));
        for x in active() {
            let Some(snat) = x.snat else { continue };
            let matches = self.matches(&x.from, &x.to, &x.source, &x.destination, &x.services);
            if let Snat::Fixed(a) = snat {
                for m in matches {
                    rule(o, &format!("{m}snat to {a}"));
                }
                continue;
            }
            // Masquerading ends all sessions when the address goes away. When a
            // firewall hands over, it would end them on the other one as well.
            let there = |z: &Id| x.to == Match::Any || x.to.ids().contains(z);
            for i in self.c.ports().filter(|i| i.zone.is_some_and(there)) {
                let to = i.address.map_or("masquerade".into(), |a| format!("snat to {}", a.addr));
                for m in &matches {
                    rule(o, &format!("oifname \"{}\" {m}{to}", i.name));
                }
            }
        }
        line(o, format_args!("}}"));
    }

    /// One rule can need several nftables rules, since fixed addresses, dynamic
    /// sets and protocols cannot share one expression. Each result ends with a
    /// space. An empty list means the rule can never match.
    fn matches(&self, from: &Match, to: &Match, src: &Match, dst: &Match, svc: &Match) -> Vec<String> {
        let (Some(i), Some(e)) = (self.zones("iifname", from), self.zones("oifname", to)) else { return vec![] };
        let mut out = Vec::new();
        for s in self.addresses("saddr", src) {
            for d in self.addresses("daddr", dst) {
                for p in self.services(svc) {
                    out.push(format!("{i}{e}{s}{d}{p}"));
                }
            }
        }
        out
    }

    fn nics_in(&self, zone: &Id) -> Vec<Nic> {
        self.c.ports().filter(|i| i.zone == Some(zone)).map(|i| i.name).collect()
    }

    /// `None` when the zones have no interface: "nothing", never "everything".
    fn zones(&self, key: &str, m: &Match) -> Option<String> {
        let Match::Only(ids) = m else { return Some(String::new()) };
        let all: Vec<_> = ids.iter().flat_map(|z| self.nics_in(z)).collect();
        (!all.is_empty()).then(|| format!("{key} {} ", nics(&all)))
    }

    fn addresses(&self, key: &str, m: &Match) -> Vec<String> {
        let Match::Only(ids) = m else { return vec![String::new()] };
        let ids = expand(ids, &self.c.address_groups);
        let (mut fixed, mut out) = (Vec::new(), Vec::new());
        for a in self.c.addresses.iter().filter(|a| ids.contains(&a.id)) {
            match &a.value {
                AddressValue::Network(r) | AddressValue::Range(r) => fixed.push(*r),
                AddressValue::Mac(_) | AddressValue::List(_) => out.push(format!("ct original ip {key} @{} ", dynamic_set(&a.id))),
            }
        }
        if !fixed.is_empty() {
            out.push(format!("ct original ip {key} {{ {} }} ", join(merge_ranges(fixed))));
        }
        out
    }

    fn services(&self, m: &Match) -> Vec<String> {
        let Match::Only(ids) = m else { return vec![String::new()] };
        let ids = expand(ids, &self.c.service_groups);
        let mut out = Vec::new();
        for s in self.c.services.iter().filter(|s| ids.contains(&s.id)) {
            let proto = match s.protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
                Protocol::Icmp => "icmp",
            };
            let ports = s.ports.as_ref().map(|p| format!("ct original proto-dst {{ {p} }} ")).unwrap_or_default();
            out.push(format!("meta l4proto {proto} {ports}"));
        }
        out
    }
}

/// The content of a set, for its definition.
pub(crate) fn elements(ranges: &BTreeSet<Range>) -> String {
    if ranges.is_empty() { String::new() } else { format!(" elements = {{ {} }};", join(merge_ranges(ranges.iter().copied()))) }
}

/// Every class, as a range.
fn all_marks(c: &Classes) -> String {
    let (first, last) = c.range();
    if first == last { first.to_string() } else { format!("{first}-{last}") }
}

/// Replaces groups, also nested ones, with everything they contain.
pub(crate) fn expand(ids: &[Id], groups: &[Group]) -> HashSet<Id> {
    let mut out = HashSet::new();
    let mut todo: Vec<&Id> = ids.iter().collect();
    while let Some(id) = todo.pop() {
        if out.insert(id.clone()) {
            todo.extend(groups.iter().filter(|g| g.id == *id).flat_map(|g| &g.members));
        }
    }
    out
}

fn line(o: &mut String, a: std::fmt::Arguments) {
    // Writing to a String cannot fail.
    let _ = writeln!(o, "\t{a}");
}

fn rule(o: &mut String, s: &str) {
    line(o, format_args!("\t{s}"));
}

pub(crate) fn join<T: ToString>(items: impl IntoIterator<Item = T>) -> String {
    items.into_iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn nics<T: ToString>(names: &[T]) -> String {
    format!("{{ {} }}", join(names.iter().map(|n| format!("\"{}\"", n.to_string()))))
}
