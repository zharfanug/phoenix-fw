use super::*;
use crate::{
    access,
    apps::CATALOG,
    nft::{SESSION_PORT, expand},
    proxy, tls,
};
use std::collections::{HashMap, HashSet};

impl Config {
    /// Returns every problem that prevents a commit, in plain words.
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        let zones = unique("zone", self.zones.iter().map(|z| (&z.id, &z.name)), &mut p);
        let tags = unique("tag", self.tags.iter().map(|t| (&t.id, &t.name)), &mut p);
        let used = self.zones.iter().map(|z| ("zone", &z.name, z.tag.as_slice()));
        let used = used.chain(self.policy.iter().map(|r| ("rule", &r.name, &r.tags[..])));
        for (kind, name, ids) in used.chain(self.nat.iter().map(|r| ("NAT rule", &r.name, &r.tags[..]))) {
            p.extend(ids.iter().filter(|t| !tags.contains(t)).map(|t| format!("{kind} \"{name}\": unknown tag {t}")));
        }
        // Groups share ids with what they contain, so rules can use either.
        let addresses = unique(
            "address",
            self.addresses.iter().map(|a| (&a.id, &a.name)).chain(self.address_groups.iter().map(|g| (&g.id, &g.name))),
            &mut p,
        );
        let services = unique(
            "service",
            self.services.iter().map(|s| (&s.id, &s.name)).chain(self.service_groups.iter().map(|g| (&g.id, &g.name))),
            &mut p,
        );
        unique("role", self.roles.iter().map(|r| (&r.id, &r.name)), &mut p);
        for r in self.roles.iter().filter(|r| access::BUILT_IN.contains(&r.id.to_string().as_str())) {
            p.push(format!("role \"{}\": {} is built in", r.name, r.id));
        }
        let apps = CATALOG.apps.iter().filter_map(|a| a.id.parse().ok()).collect::<Vec<Id>>();
        let mut apps: HashSet<&Id> = apps.iter().collect();
        let built_in = CATALOG.categories().filter_map(|c| c.parse().ok()).collect::<Vec<Id>>();
        let mut categories = unique("URL category", self.url_categories.iter().map(|u| (&u.id, &u.name)), &mut p);
        for u in &self.url_categories {
            if built_in.contains(&u.id) {
                p.push(format!("URL category \"{}\": {} is built in", u.name, u.id));
            }
            if u.domains.is_empty() {
                p.push(format!("URL category \"{}\": no domains", u.name));
            }
        }
        categories.extend(&built_in);
        self.check_applications(&categories, &mut p);
        apps.extend(self.applications.iter().map(|a| &a.id));
        unique("rule", self.policy.iter().map(|r| (&r.id, &r.name)), &mut p);
        unique("NAT rule", self.nat.iter().map(|r| (&r.id, &r.name)), &mut p);

        self.check_ldap(&mut p);
        if !self.syslog.ca.is_empty()
            && let Err(e) = tls::read_ca(&self.syslog.ca)
        {
            p.push(format!("syslog: the CA certificate is not valid: {e}"));
        }
        self.check_email(&mut p);
        self.check_interfaces(&zones, &mut p);
        self.check_ha(&mut p);
        self.check_tunnels(&zones, &mut p);
        self.check_routes(&mut p);
        self.check_ospf(&mut p);
        self.check_portal(&mut p);
        self.check_objects(&mut p);
        self.check_sites(&addresses, &mut p);
        self.check_protection(&zones, &addresses, &mut p);
        known("detection", [(&Match::Only(self.detection.zones.clone()), &zones)], &mut p);
        for z in self.zones.iter().filter(|z| self.detection.zones.contains(&z.id)) {
            if !self.interfaces.iter().any(|i| i.zone.as_ref() == Some(&z.id)) {
                p.push(format!("detection: zone \"{}\" has no interface, and tunnels are not looked at", z.name));
            }
        }
        for n in self.detection.ignore.iter().filter(|n| n.to_string().parse::<u32>().is_err()) {
            p.push(format!("detection: {n} is not the number of a rule"));
        }
        check_groups(&self.address_groups, &addresses, &mut p);
        check_groups(&self.service_groups, &services, &mut p);

        for r in &self.policy {
            let w = format!("rule \"{}\"", r.name);
            known(
                &w,
                [
                    (&r.from, &zones),
                    (&r.to, &zones),
                    (&r.source, &addresses),
                    (&r.destination, &addresses),
                    (&r.services, &services),
                    (&r.apps, &apps),
                    (&r.categories, &categories),
                ],
                &mut p,
            );
        }
        for r in &self.nat {
            let w = format!("NAT rule \"{}\"", r.name);
            known(
                &w,
                [(&r.from, &zones), (&r.to, &zones), (&r.source, &addresses), (&r.destination, &addresses), (&r.services, &services)],
                &mut p,
            );
            self.check_nat(&w, r, &mut p);
        }
        self.check_dhcp(&mut p);
        self.check_dns(&mut p);
        p
    }

    fn check_ldap(&self, p: &mut Vec<String>) {
        let l = &self.ldap;
        if !l.servers.is_empty() && (l.bind_dn.is_none() || l.base_dn.is_none()) {
            p.push("LDAP: the bind account and the search base are needed".into());
        }
        if !l.ca.is_empty()
            && let Err(e) = tls::read_ca(&l.ca)
        {
            p.push(format!("LDAP: the CA certificate is not valid: {e}"));
        }
        for (n, g) in self.ldap_groups.iter().enumerate() {
            if !self.has_role(&g.role.to_string()) {
                p.push(format!("LDAP group {}: unknown role {}", g.group, g.role));
            }
            if self.ldap_groups[..n].iter().any(|o| o.group.same(&g.group)) {
                p.push(format!("LDAP group {}: listed twice", g.group));
            }
        }
    }

    pub fn has_role(&self, role: &str) -> bool {
        access::BUILT_IN.contains(&role) || self.roles.iter().any(|r| r.id.to_string() == role)
    }

    fn check_interfaces(&self, zones: &HashSet<&Id>, p: &mut Vec<String>) {
        let mut names = HashSet::new();
        let mut nets: Vec<(&Nic, Range)> = Vec::new();
        for i in &self.interfaces {
            if !names.insert(&i.name) {
                p.push(format!("interface {}: listed twice", i.name));
            }
            if let Some(z) = i.zone.as_ref().filter(|z| !zones.contains(z)) {
                p.push(format!("interface {}: unknown zone {z}", i.name));
            }
            if [i.limit_in, i.limit_out].into_iter().flatten().any(|n| !(1..=100_000).contains(&n)) {
                p.push(format!("interface {}: a limit must be between 1 and 100000 Mbit/s", i.name));
            }
            if i.mtu.is_some_and(|m| !(576..=9216).contains(&m)) {
                p.push(format!("interface {}: MTU must be 576 to 9216", i.name));
            }
            match (i.mode, i.address) {
                (Mode::Static, None) => p.push(format!("interface {}: a fixed address is missing", i.name)),
                (Mode::Dhcp, Some(_)) => p.push(format!("interface {}: has an address although it uses DHCP", i.name)),
                (Mode::Dhcp, None) => {}
                (Mode::Static, Some(a)) => {
                    let net = a.range();
                    if a.len < 31 && (a.addr == net.first || a.addr == net.last) {
                        p.push(format!("interface {}: {a} is the network or broadcast address", i.name));
                    }
                    for (other, _) in nets.iter().filter(|(_, n)| n.overlaps(net)) {
                        p.push(format!("interface {}: network overlaps {other}", i.name));
                    }
                    nets.push((&i.name, net));
                }
            }
        }
    }

    fn check_ha(&self, p: &mut Vec<String>) {
        let on = self.ha.link.is_some();
        for i in &self.interfaces {
            let w = format!("interface {}", i.name);
            match (i.address, i.second_address) {
                (_, Some(_)) if i.zone.is_some() => p.push(format!("{w}: in a zone, both firewalls share one address")),
                (None, Some(_)) => p.push(format!("{w}: the address of the second firewall needs one of the first")),
                (Some(a), Some(b)) => {
                    let net = a.range();
                    if a.network() != b.network() || a.addr == b.addr || (b.len < 31 && (b.addr == net.first || b.addr == net.last)) {
                        p.push(format!("{w}: {b} must be another address in {}", a.network()));
                    }
                }
                (Some(_), None) if on && i.zone.is_none() => p.push(format!("{w}: the address of the second firewall is missing")),
                (None, None) if on && i.zone.is_some() => p.push(format!("{w}: high availability needs a fixed address")),
                _ => {}
            }
        }
        if !on {
            return;
        }
        match self.ha_link() {
            None => p.push("high availability: the link is no configured interface".into()),
            Some(i) if i.zone.is_some() => p.push("high availability: the link must have no zone".into()),
            Some(i) if i.address.is_none() => p.push("high availability: the link needs fixed addresses".into()),
            Some(_) => {}
        }
        match &self.ha.second_hostname {
            None => p.push("high availability: the host name of the second firewall is missing".into()),
            Some(h) if h.to_string().eq_ignore_ascii_case(&self.hostname.to_string()) => {
                p.push("high availability: both firewalls have the same host name".into());
            }
            Some(_) => {}
        }
    }

    fn check_tunnels(&self, zones: &HashSet<&Id>, p: &mut Vec<String>) {
        let mut nets: Vec<(String, Range)> =
            self.interfaces.iter().filter_map(|i| Some((format!("interface {}", i.name), i.address?.range()))).collect();
        let (mut names, mut ports) = (HashSet::new(), HashSet::new());
        for t in &self.tunnels {
            let w = format!("tunnel {}", t.name);
            if !names.insert(&t.name) || self.interfaces.iter().any(|i| i.name == t.name.nic()) {
                p.push(format!("{w}: the name is used twice"));
            }
            if !zones.contains(&t.zone) {
                p.push(format!("{w}: unknown zone {}", t.zone));
            }
            if t.port < 1024 || [SESSION_PORT, proxy::HTTPS].contains(&t.port) {
                p.push(format!("{w}: the port must be 1024 or higher, and not {SESSION_PORT} or {}", proxy::HTTPS));
            }
            if !ports.insert(t.port) {
                p.push(format!("{w}: another tunnel has port {}", t.port));
            }
            if !(576..=9000).contains(&t.mtu()) {
                p.push(format!("{w}: MTU must be 576 to 9000"));
            }
            if t.allow.contains(&LocalService::Dhcp) {
                p.push(format!("{w}: DHCP does not work in tunnels"));
            }
            let net = t.address.range();
            if t.address.len < 31 && (t.address.addr == net.first || t.address.addr == net.last) {
                p.push(format!("{w}: {} is the network or broadcast address", t.address));
            }
            for (other, _) in nets.iter().filter(|(_, n)| n.overlaps(net)) {
                p.push(format!("{w}: network overlaps {other}"));
            }
            nets.push((w, net));
        }

        unique("peer", self.peers.iter().map(|x| (&x.id, &x.name)), p);
        let mut keys = HashSet::new();
        let mut taken: Vec<(&Name, Range)> = Vec::new();
        for x in &self.peers {
            let w = format!("peer \"{}\"", x.name);
            let tunnel = self.tunnels.iter().find(|t| t.name == x.tunnel);
            if tunnel.is_none() {
                p.push(format!("{w}: unknown tunnel {}", x.tunnel));
            }
            if x.networks.is_empty() {
                p.push(format!("{w}: has no networks"));
            }
            if x.disabled {
                continue;
            }
            if !keys.insert((&x.tunnel, &x.public_key)) {
                p.push(format!("{w}: another peer of {} has the same key", x.tunnel));
            }
            for n in &x.networks {
                let range = n.range();
                if *n != n.network() {
                    p.push(format!("{w}: did you mean {}?", n.network()));
                }
                if n.len == 0 {
                    p.push(format!("{w}: 0.0.0.0/0 would send everything there, also the tunnel itself"));
                    continue;
                }
                if tunnel.is_some_and(|t| range.contains(t.address.addr)) {
                    p.push(format!("{w}: {n} contains the address of this firewall"));
                }
                // Addresses in the network of the tunnel are what devices have.
                let own = tunnel.map(|t| t.address.range());
                for (other, _) in nets.iter().filter(|(_, o)| o.overlaps(range) && Some(*o) != own) {
                    p.push(format!("{w}: {n} overlaps {other}"));
                }
                for (other, _) in taken.iter().filter(|(_, o)| o.overlaps(range)) {
                    p.push(format!("{w}: {n} overlaps peer \"{other}\""));
                }
                taken.push((&x.name, range));
            }
        }
    }

    fn check_routes(&self, p: &mut Vec<String>) {
        let mut seen = HashSet::new();
        // The network of a DHCP interface is only known at run time.
        let any_dhcp = self.interfaces.iter().any(|i| i.mode == Mode::Dhcp);
        for r in &self.routes {
            if r.destination != r.destination.network() {
                p.push(format!("route {}: did you mean {}?", r.destination, r.destination.network()));
            }
            if !seen.insert((r.destination.to_string(), r.metric)) {
                p.push(format!("route {}: listed twice with the same metric", r.destination));
            }
            if self.interfaces.iter().any(|i| i.owns(r.gateway)) {
                p.push(format!("route {}: the gateway is this firewall", r.destination));
            } else if self.interface_for(r.gateway).is_none() && !any_dhcp {
                p.push(format!("route {}: gateway {} is on no connected network", r.destination, r.gateway));
            }
        }
    }

    fn check_portal(&self, p: &mut Vec<String>) {
        let Some(name) = &self.portal.tunnel else { return };
        match self.tunnels.iter().find(|t| t.name == *name) {
            None => p.push(format!("VPN portal: unknown tunnel {name}")),
            Some(t) if t.address.len > 30 => p.push(format!("VPN portal: {} has no room for devices", t.address.network())),
            Some(_) => {}
        }
        if self.portal.endpoint.is_none() {
            p.push("VPN portal: the address where devices reach this firewall is missing".into());
        }
        for n in self.portal.networks.iter().filter(|n| **n != n.network()) {
            p.push(format!("VPN portal: did you mean {}?", n.network()));
        }
    }

    fn check_email(&self, p: &mut Vec<String>) {
        let e = &self.email;
        if e.server.is_some() && (e.from.is_none() || e.to.is_empty()) {
            p.push("email: a sender and a recipient are needed".into());
        }
        if !e.user.is_empty() && e.security == MailSecurity::None {
            p.push("email: a login needs encryption".into());
        }
        if e.user.contains(char::is_control) {
            p.push("email: the user name is not valid".into());
        }
        if !e.ca.is_empty()
            && let Err(x) = tls::read_ca(&e.ca)
        {
            p.push(format!("email: the CA certificate is not valid: {x}"));
        }
    }

    fn check_protection(&self, zones: &HashSet<&Id>, addresses: &HashSet<&Id>, p: &mut Vec<String>) {
        let x = &self.protection;
        known("protection", [(&x.limited, zones), (&Match::Only(x.never_block.clone()), addresses)], p);
        let ids = expand(&x.never_block, &self.address_groups);
        for a in self.addresses.iter().filter(|a| ids.contains(&a.id) && a.value.fixed().is_none()) {
            p.push(format!("protection: address \"{}\" is a MAC or a list, which does not work here", a.name));
        }
        if !(1..=8760).contains(&x.block_hours) {
            p.push("protection: the time must be 1 to 8760 hours".into());
        }
        if [x.new_sessions_per_second, x.open_sessions].contains(&Some(0)) {
            p.push("protection: limits must be 1 or higher".into());
        }
    }

    fn check_sites(&self, addresses: &HashSet<&Id>, p: &mut Vec<String>) {
        for n in &self.proxy.interfaces {
            match self.ports().find(|x| x.name == *n) {
                None => p.push(format!("sites: there is no interface {n}")),
                Some(x) if x.zone.is_none() => p.push(format!("sites: interface {n} needs a zone")),
                Some(x) if x.allow.contains(&LocalService::Https) => {
                    p.push(format!("sites: port 443 of {n} already leads to the web interface of this firewall"));
                }
                Some(_) => {}
            }
        }
        if !self.proxy.acme_ca.is_empty()
            && let Err(e) = tls::read_ca(&self.proxy.acme_ca)
        {
            p.push(format!("sites: the CA certificate is not valid: {e}"));
        }
        unique("certificate", self.certificates.iter().map(|x| (&x.id, &x.name)), p);
        for x in &self.certificates {
            if [ACME, PLAIN].contains(&x.id.to_string().as_str()) {
                p.push(format!("certificate \"{}\": {} is built in", x.name, x.id));
            }
            if let Err(e) = tls::certificate_key_id(&x.chain) {
                p.push(format!("certificate \"{}\": {e}", x.name));
            }
        }
        unique("site", self.sites.iter().map(|s| (&s.id, &s.name)), p);
        if self.proxy.interfaces.is_empty() && self.sites.iter().any(|s| !s.disabled) {
            p.push("sites: choose the interfaces where they are reached".into());
        }
        let mut taken = HashMap::new();
        for s in &self.sites {
            let w = format!("site \"{}\"", s.name);
            if s.hosts.is_empty() {
                p.push(format!("{w}: no host names"));
            }
            if s.servers.is_empty() {
                p.push(format!("{w}: no servers"));
            }
            for u in &s.servers {
                let (host, has_path) = u.host();
                if has_path {
                    p.push(format!("{w}: {u} must end after the host or port"));
                }
                let own = host.parse().is_ok_and(|a: Ipv4Addr| {
                    a.is_loopback()
                        || a.is_unspecified()
                        || self.tunnels.iter().any(|t| t.address.addr == a)
                        || self.interfaces.iter().any(|i| i.owns(a))
                });
                if own || host.eq_ignore_ascii_case("localhost") {
                    p.push(format!("{w}: {u} is this firewall"));
                }
            }
            if s.requests_per_second == Some(0) {
                p.push(format!("{w}: the limit must be 1 or higher"));
            }
            known(&w, [(&s.access, addresses)], p);
            let ids = expand(s.access.ids(), &self.address_groups);
            for a in self.addresses.iter().filter(|a| ids.contains(&a.id) && a.value.fixed().is_none()) {
                p.push(format!("{w}: address \"{}\" is a MAC or a list, which does not work here", a.name));
            }
            let own = self.certificates.iter().find(|x| x.id == s.certificate);
            if own.is_none() && ![ACME, PLAIN].contains(&s.certificate.to_string().as_str()) {
                p.push(format!("{w}: unknown certificate {}", s.certificate));
            }
            for h in &s.hosts {
                let h = h.to_string().to_lowercase();
                if let Some(x) = own.filter(|x| tls::certificate_key_id(&x.chain).is_ok() && !tls::is_for(&x.chain, &h)) {
                    p.push(format!("{w}: certificate \"{}\" is not for {h}", x.name));
                }
                if !s.disabled
                    && let Some(other) = taken.insert((h.clone(), &s.path), &s.name)
                {
                    p.push(format!("{w}: \"{other}\" has {h} as well"));
                }
            }
        }
    }

    fn check_ospf(&self, p: &mut Vec<String>) {
        let mut seen = HashSet::new();
        for i in &self.ospf_interfaces {
            let w = format!("OSPF on {}", i.interface);
            if !seen.insert(&i.interface) {
                p.push(format!("{w}: listed twice"));
            }
            match self.ports().find(|x| x.name == i.interface) {
                None => p.push(format!("{w}: there is no such interface")),
                Some(x) if x.zone.is_none() => p.push(format!("{w}: the interface needs a zone")),
                Some(_) => {}
            }
            if i.cost == Some(0) {
                p.push(format!("{w}: the cost must be 1 or higher"));
            }
            if i.dead_seconds.is_some_and(|s| s < 4 || s % 4 != 0) {
                p.push(format!("{w}: the time must be a multiple of 4 seconds"));
            }
            let peers = self.peers.iter().filter(|x| !x.disabled && x.tunnel.nic() == i.interface).count()
                + usize::from(self.portal.tunnel.as_ref().is_some_and(|t| t.nic() == i.interface)) * 2;
            if self.tunnel(&i.interface).is_some() && !i.passive && peers > 1 {
                p.push(format!("{w}: the tunnel may have only one peer, because any network can be behind it"));
            }
        }
        if !self.ospf_interfaces.is_empty() && self.router_id().is_none() {
            p.push("OSPF: the router ID is missing".into());
        }
    }

    /// The interface with a fixed address in the same network as `a`.
    pub fn interface_for(&self, a: Ipv4Addr) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.address.is_some_and(|c| c.range().contains(a)))
    }

    fn check_objects(&self, p: &mut Vec<String>) {
        let mut macs = HashMap::new();
        for a in &self.addresses {
            if let AddressValue::Mac(m) = &a.value
                && let Some(other) = macs.insert(m, &a.name)
            {
                p.push(format!("address \"{}\": same MAC as \"{other}\"", a.name));
            }
        }
        for s in &self.services {
            if s.protocol == Protocol::Icmp && s.ports.is_some() {
                p.push(format!("service \"{}\": ICMP has no ports", s.name));
            }
        }
    }

    fn check_nat(&self, w: &str, r: &NatRule, p: &mut Vec<String>) {
        if r.snat.is_none() && r.dnat.is_none() {
            p.push(format!("{w}: translates nothing"));
        }
        if r.dnat.is_some() && r.destination == Match::Any {
            p.push(format!("{w}: needs a specific destination to translate"));
        }
        if let Some(port) = r.dnat_port {
            let one = match r.services.ids() {
                [id] => self.services.iter().any(|s| s.id == *id && s.protocol != Protocol::Icmp),
                _ => false,
            };
            if port == 0 || r.dnat.is_none() || !one {
                p.push(format!("{w}: a new port needs a new destination and exactly one TCP or UDP service"));
            }
        }
    }

    fn check_dhcp(&self, p: &mut Vec<String>) {
        let mut seen = HashSet::new();
        for d in &self.dhcp {
            if d.register_names && d.domain.is_none() {
                p.push(format!("DHCP on {}: registering names needs a domain", d.interface));
            }
            let w = format!("DHCP on {}", d.interface);
            if !seen.insert(&d.interface) {
                p.push(format!("{w}: listed twice"));
            }
            let Some((nic, own)) = self.interfaces.iter().find(|i| i.name == d.interface).and_then(|i| Some((i, i.address?))) else {
                p.push(format!("{w}: the interface needs a fixed address"));
                continue;
            };
            if !(120..=31_536_000).contains(&d.lease_seconds) {
                p.push(format!("{w}: lease time must be 120 seconds to 1 year"));
            }
            if d.ranges.is_empty() && d.reservations.is_empty() {
                p.push(format!("{w}: has nothing to hand out"));
            }
            for (n, r) in d.ranges.iter().enumerate() {
                if !own.range().covers(*r) {
                    p.push(format!("{w}: {r} is outside {}", own.network()));
                }
                if r.contains(own.addr) || nic.second_address.is_some_and(|a| r.contains(a.addr)) {
                    p.push(format!("{w}: {r} contains the firewall address"));
                }
                if d.ranges[..n].iter().any(|o| o.overlaps(*r)) {
                    p.push(format!("{w}: {r} overlaps another range"));
                }
            }
            let (mut macs, mut ips) = (HashSet::new(), HashSet::new());
            for r in &d.reservations {
                if !macs.insert(r.mac) {
                    p.push(format!("{w}: {} is reserved twice", r.mac));
                }
                if !ips.insert(r.ip) {
                    p.push(format!("{w}: {} is reserved twice", r.ip));
                }
                if !own.range().contains(r.ip) || nic.owns(r.ip) {
                    p.push(format!("{w}: {} cannot be reserved in {}", r.ip, own.network()));
                }
            }
        }
    }

    fn check_dns(&self, p: &mut Vec<String>) {
        let mut seen = HashSet::new();
        for z in &self.dns.zones {
            if z.servers.is_empty() {
                p.push(format!("DNS zone {}: has no servers", z.domain));
            }
            if !seen.insert(z.domain.to_string().to_lowercase()) {
                p.push(format!("DNS zone {}: listed twice", z.domain));
            }
        }
    }
}

impl Config {
    fn check_applications(&self, categories: &HashSet<&Id>, p: &mut Vec<String>) {
        unique("application", self.applications.iter().map(|a| (&a.id, &a.name)), p);
        let mut owners: HashMap<String, &Name> = HashMap::new();
        for a in &self.applications {
            let w = format!("application \"{}\"", a.name);
            let (id, name) = (a.id.to_string(), a.name.to_string());
            if CATALOG.apps.iter().any(|b| b.id == id || b.name.eq_ignore_ascii_case(&name)) {
                p.push(format!("{w}: {name} ({id}) is built in"));
            }
            if let Some(c) = a.category.as_ref().filter(|c| !categories.contains(c)) {
                p.push(format!("{w}: refers to unknown {c}"));
            }
            if a.domains.is_empty() {
                p.push(format!("{w}: no domains"));
            }
            for d in &a.domains {
                if let Some(other) = owners.insert(d.to_string().to_ascii_lowercase(), &a.name) {
                    p.push(format!("{w}: {d} is already in \"{other}\""));
                }
            }
        }
    }
}

fn unique<'a>(kind: &str, items: impl Iterator<Item = (&'a Id, &'a Name)>, p: &mut Vec<String>) -> HashSet<&'a Id> {
    let (mut ids, mut names) = (HashSet::new(), HashSet::new());
    for (id, name) in items {
        if !ids.insert(id) {
            p.push(format!("{kind} \"{name}\": id {id} is used twice"));
        }
        if !names.insert(name.to_string().to_lowercase()) {
            p.push(format!("{kind} \"{name}\": name is used twice"));
        }
    }
    ids
}

fn known<const N: usize>(w: &str, fields: [(&Match, &HashSet<&Id>); N], p: &mut Vec<String>) {
    for (m, ids) in fields {
        for id in m.ids().iter().filter(|id| !ids.contains(id)) {
            p.push(format!("{w}: refers to unknown {id}"));
        }
    }
}

fn check_groups(groups: &[Group], ids: &HashSet<&Id>, p: &mut Vec<String>) {
    let by_id: HashMap<&Id, &Group> = groups.iter().map(|g| (&g.id, g)).collect();
    for g in groups {
        if g.members.is_empty() {
            p.push(format!("group \"{}\": is empty", g.name));
        }
        for m in g.members.iter().filter(|m| !ids.contains(m)) {
            p.push(format!("group \"{}\": unknown member {m}", g.name));
        }
        let (mut todo, mut seen) = (g.members.iter().collect::<Vec<_>>(), HashSet::new());
        while let Some(id) = todo.pop() {
            if *id == g.id {
                p.push(format!("group \"{}\": contains itself", g.name));
                break;
            }
            if seen.insert(id) {
                todo.extend(by_id.get(id).into_iter().flat_map(|g| &g.members));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn base() -> Value {
        json!({
            "hostname": "fw1",
            "tags": [{"id": "red", "name": "Inside", "color": "red"}],
            "zones": [{"id": "lan", "name": "LAN", "tag": "red"}, {"id": "wan", "name": "WAN"}],
            "interfaces": [
                {"name": "eth0", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"},
                {"name": "eth1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping", "dns"], "second_address": null},
                {"name": "eth2", "mode": "static", "address": "169.254.7.1/30", "second_address": "169.254.7.2/30"}
            ],
            "ha": {"link": "eth2", "second_hostname": "fw2"},
            "routes": [{"destination": "0.0.0.0/0", "gateway": "198.51.100.254"}],
            "addresses": [{"id": "web", "name": "Web", "type": "network", "value": "10.1.0.10"},
                          {"id": "vm", "name": "VM", "type": "mac", "value": "00:50:56:00:00:01"}],
            "address_groups": [{"id": "grp", "name": "Group", "members": ["web"]}],
            "services": [{"id": "http", "name": "HTTP", "protocol": "tcp", "ports": "80"}],
            "policy": [{"id": "r1", "name": "Out", "tags": ["red"], "from": ["lan"], "to": ["wan"], "source": ["any"], "destination": ["any"], "services": ["any"], "apps": ["any"], "categories": ["any"], "action": "allow"}],
            "url_categories": [],
            "applications": [{"id": "erp", "name": "ERP", "category": "games", "domains": ["erp.example.com"]}],
            "nat": [{"id": "n1", "name": "Out", "from": ["lan"], "to": ["wan"], "source": ["any"], "destination": ["any"], "services": ["any"], "snat": "interface"}],
            "dhcp": [{"interface": "eth1", "ranges": ["10.1.0.100-10.1.0.200"]}],
            "ldap": {"servers": ["ipa.example.com", "10.1.0.5:6360"], "bind_dn": "uid=fw,dc=example,dc=com", "base_dn": "dc=example,dc=com"},
            "ldap_groups": [{"group": "cn=admins,dc=example,dc=com", "role": "superuser"}, {"group": "cn=staff,dc=example,dc=com", "role": "readonly"}]
        })
    }

    #[test]
    fn accepts_and_round_trips() {
        let c: Config = serde_json::from_value(base()).unwrap();
        assert_eq!(c.problems(), Vec::<String>::new());
        let again: Config = serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(c, again);
    }

    /// Each edit must fail, either while reading or in the later check.
    #[test]
    fn rejects() {
        let cases = [
            ("/hostname", json!("a b"), "host name"),
            ("/zones/1/id", json!("lan"), "used twice"),
            ("/zones/1/name", json!("lan"), "name is used twice"),
            ("/zones/0/tag", json!("nope"), "zone \"LAN\": unknown tag nope"),
            ("/policy/0/tags", json!(["red", "nope"]), "unknown tag nope"),
            ("/tags/0/color", json!("#ff0000"), "unknown variant"),
            ("/interfaces/0/zone", json!("nope"), "unknown zone"),
            ("/interfaces/0/name", json!("eth1"), "listed twice"),
            ("/interfaces/1/address", json!("198.51.100.9/25"), "overlaps"),
            ("/interfaces/1/address", json!("10.1.0.0/24"), "network or broadcast"),
            ("/interfaces/1/address", json!(null), "missing"),
            ("/interfaces/1/mode", json!("dhcp"), "uses DHCP"),
            ("/routes/0/gateway", json!("192.0.2.1"), "no connected network"),
            ("/routes/0/gateway", json!("198.51.100.1"), "is this firewall"),
            ("/addresses/0/value", json!("10.1.0.5/24"), "host bits"),
            ("/addresses/0/id", json!("vm"), "used twice"),
            ("/address_groups/0/members", json!(["grp"]), "contains itself"),
            ("/address_groups/0/members", json!([]), "is empty"),
            ("/policy/0/source", json!(["nope"]), "unknown nope"),
            ("/policy/0/apps", json!(["nope"]), "unknown nope"),
            ("/policy/0/categories", json!(["youtube"]), "unknown youtube"),
            ("/url_categories", json!([{"id": "games", "name": "G", "domains": ["example.com"]}]), "built in"),
            ("/url_categories", json!([{"id": "mine", "name": "G", "domains": []}]), "no domains"),
            ("/applications", json!([{"id": "youtube", "name": "G", "domains": ["example.com"]}]), "built in"),
            ("/applications", json!([{"id": "mine", "name": "YouTube", "domains": ["example.com"]}]), "built in"),
            ("/applications", json!([{"id": "mine", "name": "G", "domains": []}]), "no domains"),
            ("/applications", json!([{"id": "mine", "name": "G", "category": "nope", "domains": ["example.com"]}]), "unknown nope"),
            ("/applications", json!([{"id": "mine", "name": "G", "domains": ["example.com", "Example.com"]}]), "already in"),
            ("/policy/0/source", json!([]), "is empty"),
            ("/policy/0/source", json!(["any", "web"]), "valid id"),
            ("/policy/0/action", json!("ok"), "unknown variant"),
            ("/nat/0/snat", json!(null), "translates nothing"),
            ("/nat/0/snat", json!("eth0"), "neither"),
            ("/dhcp/0/ranges", json!(["10.9.0.1-10.9.0.2"]), "outside"),
            ("/dhcp/0/ranges", json!(["10.1.0.1-10.1.0.9"]), "firewall address"),
            ("/dhcp/0/ranges", json!([]), "nothing to hand out"),
            ("/dhcp/0/interface", json!("eth9"), "fixed address"),
            ("/ldap/servers", json!(["a:0"]), "valid port"),
            ("/ldap/bind_dn", json!("admin"), "distinguished name"),
            ("/ldap/base_dn", json!(null), "search base"),
            ("/ldap", json!({"ca": "nothing"}), "no certificate"),
            ("/ldap", json!({"user_attribute": "uid=*)("}), "attribute name"),
            ("/ldap_groups/0/role", json!("nope"), "unknown role"),
            ("/ldap_groups/0/group", json!("CN=staff, dc=example,dc=com"), "listed twice"),
            ("/dhcp/0", json!({"interface": "eth1", "ranges": ["10.1.0.100-10.1.0.200"], "register_names": true}), "needs a domain"),
            ("/ha/link", json!("eth9"), "link is no configured"),
            ("/ha", json!({"link": "eth1", "second_hostname": "fw2"}), "must have no zone"),
            ("/ha/second_hostname", json!(null), "host name of the second"),
            ("/ha/second_hostname", json!("FW1"), "same host name"),
            ("/interfaces/1/second_address", json!("10.1.0.2/24"), "share one address"),
            ("/interfaces/2/second_address", json!(null), "second firewall is missing"),
            ("/interfaces/2/second_address", json!("169.254.7.1/30"), "must be another"),
            ("/interfaces/2/second_address", json!("169.254.7.2/29"), "must be another"),
            ("/interfaces/2/address", json!(null), "needs one of the first"),
            ("/interfaces/0", json!({"name": "eth0", "zone": "wan", "mode": "dhcp"}), "needs a fixed address"),
            ("/routes/0/gateway", json!("169.254.7.2"), "is this firewall"),
        ];
        for (path, value, want) in cases {
            let mut v = base();
            *v.pointer_mut(path).unwrap() = value.clone();
            let got = match serde_json::from_value::<Config>(v) {
                Ok(c) => c.problems().join("\n"),
                Err(e) => e.to_string(),
            };
            assert!(got.contains(want), "{path} = {value}: wanted {want:?}, got {got:?}");
        }
    }

    #[test]
    fn each_firewall_of_a_pair_sees_its_own_values() {
        let c: Config = serde_json::from_value(base()).unwrap();
        assert_eq!(c.local(1), c);
        let two = c.local(2);
        assert_eq!((two.hostname.to_string(), two.interfaces[2].address.unwrap().to_string()), ("fw2".into(), "169.254.7.2/30".into()));
        assert_eq!(two.interfaces[1], c.interfaces[1], "shared");
        assert_eq!(two.problems(), Vec::<String>::new());
        assert_eq!(two.local(2), c);
    }

    #[test]
    fn rejects_nat_that_cannot_work() {
        let mut v = base();
        v["nat"][0]["dnat"] = json!("10.1.0.10");
        v["nat"][0]["dnat_port"] = json!(8080);
        let p = serde_json::from_value::<Config>(v).unwrap().problems();
        assert_eq!(p.len(), 2, "{p:?}");
        let mut v = base();
        v["typo"] = json!(1);
        assert!(serde_json::from_value::<Config>(v).is_err());
    }

    #[test]
    fn tunnels() {
        const KEY: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
        let with = |tunnel: Value, networks: &[&str]| {
            let mut v = base();
            let mut t = json!({"name": "wg0", "zone": "lan", "address": "10.8.0.1/24", "port": 51820});
            t.as_object_mut().unwrap().extend(tunnel.as_object().unwrap().clone());
            v["tunnels"] = json!([t]);
            let peer = |id: &str, n: &[&str]| json!({"id": id, "name": id, "tunnel": "wg0", "public_key": KEY, "networks": n});
            v["peers"] = json!([peer("a", networks)]);
            serde_json::from_value::<Config>(v).unwrap()
        };
        assert_eq!(with(json!({}), &["10.8.0.2/32", "10.2.0.0/16"]).problems(), Vec::<String>::new());
        for (tunnel, networks, want) in [
            (json!({"zone": "x"}), &["10.8.0.2/32"][..], "tunnel wg0: unknown zone x"),
            (json!({"port": 53}), &["10.8.0.2/32"], "tunnel wg0: the port must be 1024 or higher, and not 3780 or 10443"),
            (json!({"address": "10.1.0.7/16"}), &["10.8.0.2/32"], "tunnel wg0: network overlaps interface eth1"),
            (json!({"allow": ["dhcp"]}), &["10.8.0.2/32"], "tunnel wg0: DHCP does not work in tunnels"),
            (json!({"name": "wg1"}), &["10.9.0.0/24"], "peer \"a\": unknown tunnel wg0"),
            (json!({}), &[], "peer \"a\": has no networks"),
            (json!({}), &["10.2.0.1/16"], "peer \"a\": did you mean 10.2.0.0/16?"),
            (json!({}), &["10.1.0.0/25"], "peer \"a\": 10.1.0.0/25 overlaps interface eth1"),
            (json!({}), &["10.8.0.0/24"], "peer \"a\": 10.8.0.0/24 contains the address of this firewall"),
            (json!({}), &["0.0.0.0/0"], "peer \"a\": 0.0.0.0/0 would send everything there, also the tunnel itself"),
        ] {
            assert_eq!(with(tunnel, networks).problems(), [want]);
        }
        let mut c = with(json!({}), &["10.2.0.0/16"]);
        let mut twin = c.peers[0].clone();
        twin.id = "b".parse().unwrap();
        twin.name = "b".parse().unwrap();
        c.peers.push(twin);
        assert_eq!(c.problems(), ["peer \"b\": another peer of wg0 has the same key", "peer \"b\": 10.2.0.0/16 overlaps peer \"a\""]);
        c.peers[1].disabled = true;
        assert_eq!(c.problems(), Vec::<String>::new());
        for bad in ["eth9", "wg", "wg1234", "wgx"] {
            assert!(bad.parse::<TunnelName>().is_err(), "{bad}");
        }
    }
}
