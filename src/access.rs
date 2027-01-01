//! Who may change what.
//!
//! Role definitions are part of the configuration. Which administrator has
//! which role is in the accounts database.

use crate::model::Config;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A part of the configuration that a role may edit. Reading is always allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    Policy,
    Nat,
    Objects,
    Network,
    /// Host name, time and the role definitions themselves.
    Device,
}

/// What one administrator may do right now.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Rights {
    /// Accounts, audit log, and every area.
    pub superuser: bool,
    pub edit: BTreeSet<Area>,
}

pub const SUPERUSER: &str = "superuser";
pub const READONLY: &str = "readonly";
/// May use the VPN portal, and nothing else.
pub const VPN: &str = "vpn";
pub const BUILT_IN: [&str; 3] = [SUPERUSER, READONLY, VPN];

/// Looks up a role in the running configuration. An unknown role can only read.
pub fn rights(role: &str, c: &Config) -> Rights {
    use Area::*;
    if role == SUPERUSER {
        return Rights { superuser: true, edit: [Policy, Nat, Objects, Network, Device].into() };
    }
    let edit = c.roles.iter().find(|r| r.id.to_string() == role).map(|r| r.edit.clone()).unwrap_or_default();
    Rights { superuser: false, edit }
}

/// Whether only a superuser may turn `a` into `b`. Who decides which directory
/// groups have which role could otherwise become one, syslog carries the audit log
/// away, and the mail server gets a password.
pub fn superuser_only(a: &Config, b: &Config) -> bool {
    let of = |c: &Config| (c.require_codes, c.ldap.clone(), c.ldap_groups.clone(), c.syslog.clone(), c.email.clone());
    of(a) != of(b)
}

/// The areas in which two configurations differ.
pub fn changed(a: &Config, b: &Config) -> BTreeSet<Area> {
    // Listing every field makes the compiler ask for an area when one is added.
    let Config {
        hostname,
        ntp,
        roles,
        require_codes,
        ldap,
        ldap_groups,
        syslog,
        email,
        ha,
        tags,
        zones,
        interfaces,
        tunnels,
        peers,
        routes,
        ospf,
        ospf_interfaces,
        portal,
        addresses,
        address_groups,
        services,
        service_groups,
        url_categories,
        applications,
        app_id,
        policy,
        protection,
        detection,
        nat,
        proxy,
        certificates,
        sites,
        dhcp,
        dns,
    } = a;
    let objects = (tags, addresses, address_groups, services, service_groups, url_categories, applications)
        == (&b.tags, &b.addresses, &b.address_groups, &b.services, &b.service_groups, &b.url_categories, &b.applications);
    let web = (proxy, certificates, sites) == (&b.proxy, &b.certificates, &b.sites);
    let network = web
        && (zones, interfaces, tunnels, peers, routes, ospf, ospf_interfaces, portal, dhcp, dns)
            == (&b.zones, &b.interfaces, &b.tunnels, &b.peers, &b.routes, &b.ospf, &b.ospf_interfaces, &b.portal, &b.dhcp, &b.dns);
    let device = (hostname, ntp, roles, require_codes, ldap, ldap_groups, syslog, email, ha)
        == (&b.hostname, &b.ntp, &b.roles, &b.require_codes, &b.ldap, &b.ldap_groups, &b.syslog, &b.email, &b.ha);
    [
        (Area::Policy, (policy, app_id, protection, detection) == (&b.policy, &b.app_id, &b.protection, &b.detection)),
        (Area::Nat, *nat == b.nat),
        (Area::Objects, objects),
        (Area::Network, network),
        (Area::Device, device),
    ]
    .into_iter()
    .filter(|(_, same)| !same)
    .map(|(area, _)| area)
    .collect()
}
