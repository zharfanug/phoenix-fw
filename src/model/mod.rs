//! The firewall configuration.
//!
//! Single values are checked while reading. [`Config::problems`] then checks
//! what depends on several items, such as references.

mod check;
mod values;

pub use values::*;

use crate::access::Area;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: HostName,
    #[serde(default)]
    pub ntp: Vec<Domain>,
    #[serde(default)]
    pub roles: Vec<Role>,
    /// Everyone needs login codes. Who has none can only set them up.
    #[serde(default)]
    pub require_codes: bool,
    #[serde(default)]
    pub ldap: Ldap,
    /// The first line with a group of the user decides the role.
    #[serde(default)]
    pub ldap_groups: Vec<LdapGroup>,
    #[serde(default)]
    pub syslog: Syslog,
    #[serde(default)]
    pub email: Mail,
    #[serde(default)]
    pub ha: Ha,
    #[serde(default)]
    pub tags: Vec<Tag>,
    #[serde(default)]
    pub zones: Vec<Zone>,
    #[serde(default)]
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub tunnels: Vec<Tunnel>,
    #[serde(default)]
    pub peers: Vec<Peer>,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub ospf: Ospf,
    /// OSPF is off without any.
    #[serde(default)]
    pub ospf_interfaces: Vec<OspfInterface>,
    #[serde(default)]
    pub portal: Portal,
    #[serde(default)]
    pub addresses: Vec<Address>,
    #[serde(default)]
    pub address_groups: Vec<Group>,
    #[serde(default)]
    pub services: Vec<Service>,
    #[serde(default)]
    pub service_groups: Vec<Group>,
    #[serde(default)]
    pub url_categories: Vec<UrlCategory>,
    /// Besides those of [`crate::apps::CATALOG`].
    #[serde(default)]
    pub applications: Vec<Application>,
    #[serde(default)]
    pub app_id: AppId,
    #[serde(default)]
    pub policy: Vec<Rule>,
    #[serde(default)]
    pub protection: Protection,
    #[serde(default)]
    pub detection: Detection,
    #[serde(default)]
    pub nat: Vec<NatRule>,
    #[serde(default)]
    pub proxy: Proxy,
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub dhcp: Vec<DhcpServer>,
    #[serde(default)]
    pub dns: Dns,
}

impl Config {
    pub fn empty(hostname: HostName) -> Self {
        Config {
            hostname,
            ntp: vec![],
            roles: vec![],
            require_codes: false,
            ldap: Ldap::default(),
            ldap_groups: vec![],
            syslog: Syslog::default(),
            email: Mail::default(),
            ha: Ha::default(),
            tags: vec![],
            zones: vec![],
            interfaces: vec![],
            tunnels: vec![],
            peers: vec![],
            routes: vec![],
            ospf: Ospf::default(),
            ospf_interfaces: vec![],
            portal: Portal::default(),
            addresses: vec![],
            address_groups: vec![],
            services: vec![],
            service_groups: vec![],
            url_categories: vec![],
            applications: vec![],
            app_id: AppId::default(),
            policy: vec![],
            protection: Protection::default(),
            detection: Detection::default(),
            nat: vec![],
            proxy: Proxy::default(),
            certificates: vec![],
            sites: vec![],
            dhcp: vec![],
            dns: Dns::default(),
        }
    }

    /// The configuration as firewall 1 or 2 of a pair sees it: `hostname` and
    /// `address` are its own, the `second_` ones those of the other.
    pub fn local(&self, node: u8) -> Config {
        let mut c = self.clone();
        if node == 2 && c.ha.link.is_some() {
            if let Some(h) = &mut c.ha.second_hostname {
                std::mem::swap(h, &mut c.hostname);
            }
            for i in c.interfaces.iter_mut().filter(|i| i.second_address.is_some()) {
                std::mem::swap(&mut i.address, &mut i.second_address);
            }
        }
        c
    }

    /// Everything that packets can pass through.
    pub fn ports(&self) -> impl Iterator<Item = Port<'_>> {
        let nics =
            self.interfaces.iter().map(|i| Port { name: i.name.clone(), zone: i.zone.as_ref(), address: i.address, allow: &i.allow });
        let tunnels =
            self.tunnels.iter().map(|t| Port { name: t.name.nic(), zone: Some(&t.zone), address: Some(t.address), allow: &t.allow });
        nics.chain(tunnels)
    }

    pub fn tunnel(&self, name: &Nic) -> Option<&Tunnel> {
        self.tunnels.iter().find(|t| t.name.nic() == *name)
    }

    /// With high availability, the link between the two firewalls.
    pub fn ha_link(&self) -> Option<&Interface> {
        let link = self.ha.link.as_ref()?;
        self.interfaces.iter().find(|i| i.name == *link)
    }
}

/// Two firewalls with this same configuration, of which one is active. Off
/// without a link.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ha {
    /// The interface between the two. It has no zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<Nic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_hostname: Option<HostName>,
}

/// What administrators with this role may edit. `superuser` and `readonly`
/// always exist and are not listed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub id: Id,
    pub name: Name,
    pub edit: BTreeSet<Area>,
}

/// Directory for administrators. Without servers it is off. The password of
/// the bind account is kept in the accounts database.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ldap {
    /// Tried in order.
    pub servers: Vec<HostPort>,
    pub tls: LdapTls,
    /// Certificates in PEM form that sign the servers. Empty: public ones.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ca: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_dn: Option<Dn>,
    /// Where users are searched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_dn: Option<Dn>,
    /// The attribute with the login name.
    pub user_attribute: Attribute,
}

impl Default for Ldap {
    fn default() -> Self {
        Ldap { servers: vec![], tls: LdapTls::Ldaps, ca: String::new(), bind_dn: None, base_dn: None, user_attribute: Attribute::uid() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LdapTls {
    Ldaps,
    Starttls,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LdapGroup {
    pub group: Dn,
    pub role: Id,
}

/// Who gets alerts by email. Off without a server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Mail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<HostPort>,
    pub security: MailSecurity,
    /// Certificates in PEM form that sign the server. Empty: public ones.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ca: String,
    /// Empty: no login.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<Email>,
    pub to: Vec<Email>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailSecurity {
    #[default]
    Starttls,
    Tls,
    None,
}

/// Servers that get a copy of the audit log and the alerts. Each gets everything.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Syslog {
    pub servers: Vec<HostPort>,
    pub transport: SyslogTransport,
    /// Certificates in PEM form that sign the servers. Empty: public ones.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ca: String,
    /// Also send every logged session when it ends.
    pub traffic: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogTransport {
    Udp,
    #[default]
    Tcp,
    Tls,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub id: Id,
    pub name: Name,
    /// Gives the zone its colour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<Id>,
}

/// Helps people to tell things apart. It changes nothing in the traffic.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tag {
    pub id: Id,
    pub name: Name,
    #[serde(default)]
    pub color: Color,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Color {
    #[default]
    Gray,
    Red,
    Orange,
    Yellow,
    Lime,
    Green,
    Teal,
    Cyan,
    Blue,
    Purple,
    Pink,
    Brown,
}

/// One virtual NIC. Without a zone it is for management: nothing is forwarded.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub name: Nic,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<Id>,
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Cidr>,
    /// Address of the second firewall of a pair, on interfaces without a zone.
    /// Addresses in zones belong to whichever is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_address: Option<Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// The most that comes in here, in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_in: Option<u32>,
    /// The most that leaves here, in Mbit/s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_out: Option<u32>,
    /// Services of the firewall itself that hosts here may use.
    #[serde(default)]
    pub allow: BTreeSet<LocalService>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Interface {
    /// Whether this is an address of the firewall, or of the other one.
    pub fn owns(&self, ip: Ipv4Addr) -> bool {
        [self.address, self.second_address].iter().flatten().any(|a| a.addr == ip)
    }
}

/// What interfaces and tunnels have in common.
pub struct Port<'a> {
    pub name: Nic,
    pub zone: Option<&'a Id>,
    pub address: Option<Cidr>,
    pub allow: &'a BTreeSet<LocalService>,
}

/// A WireGuard interface. All have the same key, which is not configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    pub name: TunnelName,
    pub zone: Id,
    pub address: Cidr,
    /// UDP port on which peers reach this firewall.
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub allow: BTreeSet<LocalService>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Tunnel {
    /// Fits into an IPv4 packet of 1500 bytes, also with PPPoE.
    pub fn mtu(&self) -> u16 {
        self.mtu.unwrap_or(1420)
    }
}

/// The other end of a tunnel: a site or a single device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub id: Id,
    pub name: Name,
    pub tunnel: TunnelName,
    #[serde(default)]
    pub disabled: bool,
    pub public_key: PublicKey,
    /// Missing: it calls us.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<HostPort>,
    /// Addresses behind it. Nothing else is accepted from it.
    pub networks: Vec<Cidr>,
    /// Seconds between packets that keep the way through a NAT open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Static,
    Dhcp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalService {
    Ping,
    Https,
    Ssh,
    Dns,
    Dhcp,
    /// The VPN portal.
    Portal,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub destination: Cidr,
    pub gateway: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<u32>,
}

/// Against attackers and floods.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Protection {
    /// Drop everything from those who attack web sites.
    pub block_attackers: bool,
    /// The same for those who try many closed ports.
    pub block_scans: bool,
    /// The same for those who guess passwords of the firewall itself.
    pub block_logins: bool,
    pub block_hours: u16,
    /// Addresses and groups that are never blocked or limited.
    pub never_block: Vec<Id>,
    /// Zones where scans and the limits count.
    pub limited: Match,
    /// For each source address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_sessions_per_second: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_sessions: Option<u32>,
}

impl Default for Protection {
    fn default() -> Self {
        Protection {
            block_attackers: false,
            block_scans: false,
            block_logins: false,
            block_hours: 4,
            never_block: vec![],
            limited: Match::Any,
            new_sessions_per_second: None,
            open_sessions: None,
        }
    }
}

/// Attacks in the traffic, by known patterns.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Detection {
    /// Where to look. Empty: nowhere.
    pub zones: Vec<Id>,
    /// Also rules that only inform, or are often wrong.
    pub all_rules: bool,
    /// Block the outside address of a serious one.
    pub block: bool,
    /// Numbers of rules.
    pub ignore: Vec<Id>,
    /// Another tar.gz file with rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<ListUrl>,
}

/// Certificate of a site: from a public authority, on demand.
pub const ACME: &str = "acme";
/// No certificate: the site is not encrypted.
pub const PLAIN: &str = "http";

/// How web sites are published. See [`Site`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Proxy {
    /// Where ports 80 and 443 lead to the sites.
    pub interfaces: Vec<Nic>,
    /// The authority warns here before a certificate ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_email: Option<Email>,
    /// Missing: Let's Encrypt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acme_server: Option<Url>,
    /// Certificates in PEM form that the server is checked with.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub acme_ca: String,
}

/// Its private key is not part of the configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub id: Id,
    pub name: Name,
    /// In PEM form, followed by those of the authorities in between.
    pub chain: String,
}

/// A web site that the firewall passes on to servers behind it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub id: Id,
    pub name: Name,
    #[serde(default)]
    pub disabled: bool,
    pub hosts: Vec<Domain>,
    /// Only what starts like this. The longest match wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<UrlPath>,
    /// Requests are spread over all of them.
    pub servers: Vec<Url>,
    /// Accept any certificate of the servers.
    #[serde(default)]
    pub any_server_certificate: bool,
    /// Servers that do not answer this well get no requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_path: Option<UrlPath>,
    /// A [`Certificate`], [`ACME`] or [`PLAIN`].
    pub certificate: Id,
    /// Who may come in.
    #[serde(default)]
    pub access: Match,
    /// For each client address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests_per_second: Option<u16>,
    /// Asked about each request, such as authentik. It answers 2xx if the
    /// person is logged in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<Url>,
    /// Look for attacks in each request.
    #[serde(default)]
    pub waf: bool,
    /// Browsers never use the site without encryption again.
    #[serde(default)]
    pub hsts: bool,
}

/// Where people with the role `vpn` connect their own devices. Off without a
/// tunnel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Portal {
    /// Devices get addresses in the network of this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<TunnelName>,
    /// How devices reach the firewall. Without a port, that of the tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<HostPort>,
    /// What devices send into the tunnel. Empty: everything.
    pub networks: Vec<Cidr>,
    pub dns: Vec<Ipv4Addr>,
    /// For each person.
    pub max_devices: u8,
}

impl Default for Portal {
    fn default() -> Self {
        Portal { tunnel: None, endpoint: None, networks: vec![], dns: vec![], max_devices: 5 }
    }
}

/// Learns routes from neighbours, and tells them ours. The password is not
/// part of the configuration.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Ospf {
    /// Missing: the address of the first interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<Ipv4Addr>,
    /// Neighbours need the password.
    pub authenticate: bool,
    /// Tell others about static routes and the networks of VPN peers.
    pub announce_static: bool,
    /// Tell others that the internet is here, while there is a default route.
    pub announce_default: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfInterface {
    /// An interface or a tunnel.
    pub interface: Nic,
    pub area: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<u16>,
    /// Its network is announced, but there are no neighbours.
    #[serde(default)]
    pub passive: bool,
    /// A silent neighbour is gone after this time. All on a network need the
    /// same. Greetings are sent four times as often.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_seconds: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AddressText", into = "AddressText")]
pub struct Address {
    pub id: Id,
    pub name: Name,
    pub value: AddressValue,
    /// Ids of tags, or free text.
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AddressValue {
    Network(Range),
    Range(Range),
    /// Follows the DHCP lease of this adapter.
    Mac(Mac),
    /// Published by others, see [`crate::lists`].
    List(ListUrl),
}

impl AddressValue {
    /// The addresses, if they are part of the configuration.
    pub fn fixed(&self) -> Option<Range> {
        match self {
            AddressValue::Network(r) | AddressValue::Range(r) => Some(*r),
            AddressValue::Mac(_) | AddressValue::List(_) => None,
        }
    }
}

/// How an address is written: a type and one text value.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressText {
    id: Id,
    name: Name,
    r#type: AddressType,
    value: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AddressType {
    Network,
    Range,
    Mac,
    List,
}

impl TryFrom<AddressText> for Address {
    type Error = String;
    fn try_from(t: AddressText) -> Result<Self, String> {
        let value = match t.r#type {
            AddressType::Network => {
                let c: Cidr = if t.value.contains('/') { t.value.parse()? } else { format!("{}/32", t.value).parse()? };
                if c != c.network() {
                    return Err(format!("{} has host bits set, did you mean {}?", t.value, c.network()));
                }
                AddressValue::Network(c.range())
            }
            AddressType::Range => AddressValue::Range(t.value.parse()?),
            AddressType::Mac => AddressValue::Mac(t.value.parse()?),
            AddressType::List => AddressValue::List(t.value.parse()?),
        };
        Ok(Address { id: t.id, name: t.name, value, tags: t.tags })
    }
}

impl From<Address> for AddressText {
    fn from(a: Address) -> Self {
        let (r#type, value) = match a.value {
            AddressValue::Network(r) => {
                let len = (r.first.to_bits() ^ r.last.to_bits()).leading_zeros();
                (AddressType::Network, if len == 32 { r.first.to_string() } else { format!("{}/{len}", r.first) })
            }
            AddressValue::Range(r) => (AddressType::Range, r.to_string()),
            AddressValue::Mac(m) => (AddressType::Mac, m.to_string()),
            AddressValue::List(u) => (AddressType::List, u.to_string()),
        };
        AddressText { id: a.id, name: a.name, r#type, value, tags: a.tags }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: Id,
    pub name: Name,
    pub members: Vec<Id>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub id: Id,
    pub name: Name,
    pub protocol: Protocol,
    /// Missing means all ports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Ports>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

/// What a rule field matches, written as `["any"]` or a list of ids.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub enum Match {
    #[default]
    Any,
    Only(Vec<Id>),
}

impl Match {
    pub fn is_any(&self) -> bool {
        *self == Match::Any
    }
    pub fn ids(&self) -> &[Id] {
        match self {
            Match::Any => &[],
            Match::Only(v) => v,
        }
    }
}

impl TryFrom<Vec<String>> for Match {
    type Error = String;
    fn try_from(v: Vec<String>) -> Result<Self, String> {
        match v.as_slice() {
            [] => Err("a rule field is empty, use \"any\" to match everything".into()),
            [one] if one == "any" => Ok(Match::Any),
            _ => v.into_iter().map(Id::try_from).collect::<Result<_, _>>().map(Match::Only),
        }
    }
}

impl From<Match> for Vec<String> {
    fn from(m: Match) -> Self {
        match m {
            Match::Any => vec!["any".into()],
            Match::Only(v) => v.into_iter().map(String::from).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: Id,
    pub name: Name,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Id>,
    #[serde(default)]
    pub disabled: bool,
    pub from: Match,
    pub to: Match,
    pub source: Match,
    pub destination: Match,
    pub services: Match,
    /// Protocols and services of [`crate::apps::CATALOG`].
    #[serde(default, skip_serializing_if = "Match::is_any")]
    pub apps: Match,
    /// Own categories and those of the catalog.
    #[serde(default, skip_serializing_if = "Match::is_any")]
    pub categories: Match,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

impl Rule {
    /// Whether it needs to know the application.
    pub fn looks_inside(&self) -> bool {
        !self.apps.is_any() || !self.categories.is_any()
    }
}

/// Hosts that rules can name together. Everything below a domain belongs to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlCategory {
    pub id: Id,
    pub name: Name,
    pub domains: Vec<Domain>,
}

/// An application that is known by the host name. Everything below a domain
/// belongs to it, unless a longer name says otherwise.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    /// The traffic log keeps it, also after a change of the name.
    pub id: Id,
    pub name: Name,
    /// Built in, or a URL category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Id>,
    pub domains: Vec<Domain>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AppId {
    /// Look at every allowed session, not only where a rule asks, so the
    /// traffic log knows its application.
    pub all: bool,
}

/// Matches addresses as they are before translation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatRule {
    pub id: Id,
    pub name: Name,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Id>,
    #[serde(default)]
    pub disabled: bool,
    pub from: Match,
    /// Only for source translation: the way out is unknown before routing.
    pub to: Match,
    pub source: Match,
    pub destination: Match,
    pub services: Match,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snat: Option<Snat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnat: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnat_port: Option<u16>,
}

/// New source address: `interface` or a fixed address.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Snat {
    Interface,
    Fixed(Ipv4Addr),
}

impl TryFrom<String> for Snat {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        if s == "interface" {
            return Ok(Snat::Interface);
        }
        s.parse().map(Snat::Fixed).map_err(|_| format!("{s:?} is neither \"interface\" nor an IPv4 address"))
    }
}

impl From<Snat> for String {
    fn from(s: Snat) -> String {
        match s {
            Snat::Interface => "interface".into(),
            Snat::Fixed(a) => a.to_string(),
        }
    }
}

/// Leases for one interface. Gateway and DNS default to the firewall.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpServer {
    pub interface: Nic,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default)]
    pub dns: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<Domain>,
    /// Clients get a DNS name in `domain`.
    #[serde(default)]
    pub register_names: bool,
    #[serde(default = "default_lease")]
    pub lease_seconds: u32,
    #[serde(default)]
    pub reservations: Vec<Reservation>,
}

fn default_lease() -> u32 {
    3600
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub mac: Mac,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<HostName>,
}

/// The resolver. Without forwarders it asks the root servers itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Dns {
    pub forwarders: Vec<Ipv4Addr>,
    /// Do not check signatures (DNSSEC). Some forwarders do not deliver them, and
    /// then no name could be used.
    pub unsigned: bool,
    /// Domains that other servers answer.
    pub zones: Vec<DnsZone>,
    pub records: Vec<DnsRecord>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsZone {
    pub domain: Domain,
    pub servers: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub name: Domain,
    pub ip: Ipv4Addr,
}
