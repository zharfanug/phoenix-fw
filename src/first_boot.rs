//! First configuration, from the settings given when the VM was deployed.

use crate::{accounts::is_crypt, model::*, system::Adapter};
use std::net::Ipv4Addr;
use yaml_rust2::{Yaml, YamlLoader};

#[derive(Clone, Debug, PartialEq)]
pub enum Password {
    Plain(String),
    /// In the form of `/etc/shadow`. Proxmox gives no other.
    Hashed(String),
}

/// Settings from the VM properties. Everything is optional.
#[derive(Debug, Default, PartialEq)]
pub struct Settings {
    pub hostname: Option<String>,
    pub password: Option<Password>,
    pub address: Option<String>,
    pub gateway: Option<String>,
    pub ssh_key: Option<String>,
    /// MAC of the first network adapter.
    pub mac: Option<String>,
}

impl Settings {
    /// Reads the OVF environment that vSphere hands to the VM.
    pub fn from_ovf(xml: &str) -> Result<Self, String> {
        let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
        let attr = |n: roxmltree::Node, name: &str| n.attributes().find(|a| a.name() == name).map(|a| a.value().trim().to_string());
        let property = |key: &str| {
            let node = doc.descendants().find(|n| n.has_tag_name_local("Property") && attr(*n, "key").as_deref() == Some(key))?;
            attr(node, "value").filter(|v| !v.is_empty())
        };
        Ok(Settings {
            hostname: property("hostname"),
            password: property("admin_password").map(Password::Plain),
            address: property("mgmt_address"),
            gateway: property("mgmt_gateway"),
            ssh_key: property("ssh_key"),
            mac: doc.descendants().find(|n| n.has_tag_name_local("Adapter")).and_then(|n| attr(n, "mac")),
        })
    }

    /// Reads a cloud-init drive of the "NoCloud" type, as Proxmox makes it.
    pub fn from_cloud_init(user_data: &str, network: &str) -> Result<Self, String> {
        let read =
            |text: &str| YamlLoader::load_from_str(text).map(|d| d.into_iter().next().unwrap_or(Yaml::Null)).map_err(|e| e.to_string());
        let text = |v: &Yaml| v.as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (user, network) = (read(user_data)?, read(network)?);
        let password = text(&user["password"]).map(|p| if is_crypt(&p) { Password::Hashed(p) } else { Password::Plain(p) });
        let mut s = Settings {
            // Only the first part, if someone named the VM fw1.example.com.
            hostname: text(&user["hostname"]).and_then(|h| h.split('.').next().map(String::from)),
            password,
            ssh_key: user["ssh_authorized_keys"]
                .as_vec()
                .map(|keys| keys.iter().filter_map(text).collect::<Vec<_>>().join("\n"))
                .filter(|k| !k.is_empty()),
            ..Settings::default()
        };
        // The first adapter is for management. The others get their settings in
        // the web interface.
        let adapters = network["config"].as_vec().into_iter().flatten();
        if let Some(first) = adapters.into_iter().find(|c| c["type"].as_str() == Some("physical")) {
            s.mac = text(&first["mac_address"]);
            let subnets = first["subnets"].as_vec().into_iter().flatten();
            if let Some(net) = subnets.into_iter().find(|n| n["type"].as_str() == Some("static")) {
                let address = text(&net["address"]).ok_or("the address is missing")?;
                s.address = Some(match text(&net["netmask"]) {
                    Some(mask) if !address.contains('/') => {
                        let bits = mask.parse::<Ipv4Addr>().map_err(|_| format!("{mask:?} is not a network mask"))?.to_bits();
                        if bits.leading_ones() + bits.trailing_zeros() < 32 {
                            return Err(format!("{mask:?} is not a network mask"));
                        }
                        format!("{address}/{}", bits.leading_ones())
                    }
                    _ => address,
                });
                s.gateway = text(&net["gateway"]);
            }
        }
        Ok(s)
    }

    /// A configuration with only the management interface. It has no zone, so
    /// nothing is forwarded through it.
    pub fn config(&self, adapters: &[Adapter]) -> Result<Config, String> {
        let mut c = Config::empty(self.hostname.as_deref().unwrap_or("phoenix").parse()?);
        let address = self.address.as_deref().map(str::parse::<Cidr>).transpose()?;
        c.interfaces.push(Interface {
            second_address: None,
            name: self.management(adapters).ok_or("this machine has no network adapter")?.parse()?,
            zone: None,
            mode: if address.is_some() { Mode::Static } else { Mode::Dhcp },
            address,
            mtu: None,
            limit_in: None,
            limit_out: None,
            allow: [LocalService::Ping, LocalService::Https, LocalService::Ssh].into(),
            comment: "Management".into(),
        });
        if let (Some(_), Some(g)) = (address, &self.gateway) {
            let gateway: Ipv4Addr = g.parse().map_err(|_| format!("{g:?} is not a gateway address"))?;
            c.routes.push(Route { destination: "0.0.0.0/0".parse()?, gateway, metric: None });
        }
        let problems = c.problems();
        if problems.is_empty() { Ok(c) } else { Err(problems.join("\n")) }
    }

    /// The adapter vSphere lists first, else the first by name.
    fn management<'a>(&self, adapters: &'a [Adapter]) -> Option<&'a str> {
        let by_mac = adapters.iter().find(|a| self.mac.as_ref().is_some_and(|m| m.eq_ignore_ascii_case(&a.mac)));
        by_mac.or_else(|| adapters.iter().min_by_key(|a| natural(&a.name))).map(|a| a.name.as_str())
    }
}

trait LocalName {
    fn has_tag_name_local(&self, name: &str) -> bool;
}

impl LocalName for roxmltree::Node<'_, '_> {
    fn has_tag_name_local(&self, name: &str) -> bool {
        self.is_element() && self.tag_name().name() == name
    }
}

/// Sorts ens9 before ens18.
fn natural(s: &str) -> (&str, u64) {
    let prefix = s.trim_end_matches(|c: char| c.is_ascii_digit());
    (prefix, s[prefix.len()..].parse().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OVF: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Environment xmlns="http://schemas.dmtf.org/ovf/environment/1" xmlns:oe="http://schemas.dmtf.org/ovf/environment/1" xmlns:ve="http://www.vmware.com/schema/ovfenv">
  <PropertySection>
    <Property oe:key="hostname" oe:value="fw1"/>
    <Property oe:key="admin_password" oe:value="a&lt;b&amp;c"/>
    <Property oe:key="mgmt_address" oe:value="192.0.2.10/24"/>
    <Property oe:key="mgmt_gateway" oe:value="192.0.2.1"/>
    <Property oe:key="ssh_key" oe:value=""/>
  </PropertySection>
  <ve:EthernetAdapterSection>
    <ve:Adapter ve:mac="00:50:56:00:00:02" ve:network="Management" ve:unitNumber="7"/>
    <ve:Adapter ve:mac="00:50:56:00:00:01" ve:network="Untrust" ve:unitNumber="8"/>
  </ve:EthernetAdapterSection>
</Environment>"#;

    fn adapter(name: &str, mac: &str) -> Adapter {
        Adapter { name: name.into(), mac: mac.into(), up: true, addresses: vec![] }
    }

    #[test]
    fn vsphere() {
        let s = Settings::from_ovf(OVF).unwrap();
        assert_eq!((s.password.clone(), &s.ssh_key), (Some(Password::Plain("a<b&c".into())), &None));
        let c = s.config(&[adapter("ens161", "00:50:56:00:00:01"), adapter("ens192", "00:50:56:00:00:02")]).unwrap();
        assert_eq!(c.interfaces[0].name.to_string(), "ens192");
        assert_eq!((c.interfaces[0].mode, c.routes.len()), (Mode::Static, 1));
    }

    #[test]
    fn proxmox() {
        let user = "#cloud-config\nhostname: fw1.example.com\nmanage_etc_hosts: true\nuser: admin\npassword: $5$salt$hash\nssh_authorized_keys:\n  - ssh-ed25519 AAAA one\n  - ssh-ed25519 BBBB two\nchpasswd:\n  expire: False\nusers:\n  - default\n";
        let fixed = "version: 1\nconfig:\n    - type: physical\n      name: eth0\n      mac_address: 'bc:24:11:00:00:02'\n      subnets:\n      - type: static\n        address: '192.0.2.10'\n        netmask: '255.255.255.128'\n        gateway: '192.0.2.1'\n    - type: nameserver\n      address:\n      - '192.0.2.53'\n";
        let s = Settings::from_cloud_init(user, fixed).unwrap();
        assert_eq!(s.password, Some(Password::Hashed("$5$salt$hash".into())));
        assert_eq!(s.ssh_key.as_deref(), Some("ssh-ed25519 AAAA one\nssh-ed25519 BBBB two"));
        let c = s.config(&[adapter("ens18", "bc:24:11:00:00:01"), adapter("ens19", "BC:24:11:00:00:02")]).unwrap();
        assert_eq!((c.hostname.to_string().as_str(), c.interfaces[0].name.to_string().as_str()), ("fw1", "ens19"));
        assert_eq!((c.interfaces[0].address.unwrap().to_string().as_str(), c.routes.len()), ("192.0.2.10/25", 1));

        let dhcp = "version: 1\nconfig:\n    - type: physical\n      name: eth0\n      mac_address: 'bc:24:11:00:00:02'\n      subnets:\n      - type: dhcp4\n";
        let s = Settings::from_cloud_init("#cloud-config\nhostname: fw1\npassword: plain text\n", dhcp).unwrap();
        assert_eq!((s.address, s.password), (None, Some(Password::Plain("plain text".into()))));
        assert_eq!(Settings::from_cloud_init("", "").unwrap(), Settings::default());
        assert!(Settings::from_cloud_init("a: [", "").is_err());
        assert!(Settings::from_cloud_init("", &fixed.replace("255.128", "0.255")).is_err());
    }

    #[test]
    fn no_settings() {
        let s = Settings::default();
        let c = s.config(&[adapter("ens18", "a"), adapter("ens9", "b")]).unwrap();
        assert_eq!((c.interfaces[0].name.to_string().as_str(), c.interfaces[0].mode), ("ens9", Mode::Dhcp));
        assert!(s.config(&[]).is_err());
        let bad = Settings { address: Some("10.0.0.1".into()), ..Settings::default() };
        assert!(bad.config(&[adapter("ens9", "b")]).is_err());
    }
}
