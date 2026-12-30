//! Writes the configuration of every service and reloads what changed.
//!
//! All files live under `/run`. They are written again at each boot from the
//! running version, so a stale file can never win.

use crate::{
    model::*,
    nft::{self, Live},
    store::Apply,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write,
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const HEADER: &str = "# Written by phoenixd. Changes are lost at the next commit.\n";

pub struct System {
    /// Files of phoenixd and the services it runs.
    run: PathBuf,
    /// Files of systemd-networkd.
    network: PathBuf,
}

impl Default for System {
    fn default() -> Self {
        System { run: "/run/phoenix".into(), network: "/run/systemd/network".into() }
    }
}

/// A network adapter as the kernel reports it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Adapter {
    pub name: String,
    pub mac: String,
    pub up: bool,
    pub addresses: Vec<String>,
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    let list: Vec<Value> = serde_json::from_str(&run("ip", &["-j", "addr", "show"])?).map_err(|e| format!("ip: {e}"))?;
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    Ok(list
        .iter()
        .filter(|i| i["link_type"] == "ether")
        .map(|i| Adapter {
            name: text(&i["ifname"]),
            mac: text(&i["address"]),
            up: i["operstate"] == "UP",
            addresses: i["addr_info"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|a| a["family"] == "inet")
                .map(|a| format!("{}/{}", text(&a["local"]), a["prefixlen"]))
                .collect(),
        })
        .collect())
}

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into());
    }
    // Some tools report errors on standard output.
    let text = [out.stderr, out.stdout].concat();
    Err(format!("{cmd}: {}", String::from_utf8_lossy(&text).trim()))
}

/// Sessions counted by each rule since boot, by counter name.
pub fn hits() -> Result<HashMap<String, u64>, String> {
    let v: Value =
        serde_json::from_str(&run("nft", &["-j", "list", "counters", "table", "ip", "phoenix"])?).map_err(|e| format!("nft: {e}"))?;
    let counters = v["nftables"].as_array().into_iter().flatten().map(|x| &x["counter"]);
    Ok(counters.filter_map(|c| Some((c["name"].as_str()?.into(), c["packets"].as_u64()?))).collect())
}

impl System {
    fn nft(&self) -> PathBuf {
        self.run.join("ruleset.nft")
    }
    fn kea(&self) -> PathBuf {
        self.run.join("kea-dhcp4.conf")
    }
    fn unbound(&self) -> PathBuf {
        self.run.join("unbound.conf")
    }
    fn chrony(&self) -> PathBuf {
        self.run.join("chrony.conf")
    }

    fn missing(c: &Config) -> Result<HashSet<Nic>, String> {
        let present: HashSet<String> = adapters()?.into_iter().map(|a| a.name).collect();
        Ok(c.interfaces.iter().map(|i| &i.name).filter(|n| !present.contains(&n.to_string())).cloned().collect())
    }

    /// Every generated file with its content.
    fn files(&self, c: &Config, live: &Live) -> BTreeMap<PathBuf, String> {
        let mut out = BTreeMap::from([
            (self.nft(), nft::render(c, live)),
            (self.kea(), kea(c)),
            (self.unbound(), unbound(c)),
            (self.chrony(), chrony(c)),
        ]);
        for i in &c.interfaces {
            out.insert(self.network.join(format!("10-phoenix-{}.network", i.name)), network(c, i));
        }
        out
    }

    /// Removes files of interfaces that are no longer configured.
    fn remove_old_networks(&self, keep: &BTreeMap<PathBuf, String>) -> io::Result<bool> {
        let mut removed = false;
        for e in fs::read_dir(&self.network)? {
            let p = e?.path();
            let ours = p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("10-phoenix-"));
            if ours && !keep.contains_key(&p) {
                fs::remove_file(p)?;
                removed = true;
            }
        }
        Ok(removed)
    }
}

/// Writes a file that every service can read, whatever our own umask is. None
/// of these files holds a secret. Returns whether the content is new.
fn put(path: &Path, content: &str) -> io::Result<bool> {
    if fs::read(path).is_ok_and(|now| now == content.as_bytes()) {
        return Ok(false);
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(tmp, path)?;
    Ok(true)
}

impl Apply for System {
    fn check(&mut self, c: &Config) -> Result<(), String> {
        let missing = Self::missing(c)?;
        if !missing.is_empty() {
            let mut names: Vec<_> = missing.iter().map(Nic::to_string).collect();
            names.sort();
            return Err(format!("this machine has no interface {}", names.join(", ")));
        }
        let files = self.files(c, &Live::default());
        let mut errors = Vec::new();
        for (path, cmd, args) in
            [(self.nft(), "nft", &["-c", "-f"][..]), (self.kea(), "kea-dhcp4", &["-t"]), (self.unbound(), "unbound-checkconf", &[])]
        {
            let test = path.with_extension("check");
            put(&test, &files[&path]).map_err(|e| format!("{}: {e}", test.display()))?;
            let name = test.to_string_lossy();
            errors.extend(run(cmd, &[args, &[&*name]].concat()).err());
            let _ = fs::remove_file(&test);
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
    }

    /// The rules go first, so nothing new is ever reachable without them.
    fn apply(&mut self, c: &Config) -> Result<(), String> {
        let io = |e: io::Error| format!("write service files: {e}");
        let live = Live { missing: Self::missing(c)?, hits: hits().unwrap_or_default(), ..Live::default() };
        let files = self.files(c, &live);
        fs::create_dir_all(&self.network).map_err(io)?;

        put(&self.nft(), &files[&self.nft()]).map_err(io)?;
        run("nft", &["-f", &self.nft().to_string_lossy()])?;
        run("hostname", &[&c.hostname.to_string()])?;

        let mut network = self.remove_old_networks(&files).map_err(io)?;
        for (p, content) in files.iter().filter(|(p, _)| p.starts_with(&self.network)) {
            network |= put(p, content).map_err(io)?;
        }
        if network {
            run("networkctl", &["reload"])?;
        }
        for (path, unit, wanted) in [
            (self.unbound(), "phoenix-unbound", true),
            (self.chrony(), "phoenix-chrony", !c.ntp.is_empty()),
            (self.kea(), "phoenix-kea", !c.dhcp.is_empty()),
        ] {
            let changed = put(&path, &files[&path]).map_err(io)?;
            // Kea binds to addresses, so it must follow network changes.
            let verb = match (wanted, changed || (network && unit == "phoenix-kea")) {
                (false, _) => "stop",
                (true, true) => "restart",
                (true, false) => "start",
            };
            run("systemctl", &[verb, unit])?;
        }
        Ok(())
    }
}

fn network(c: &Config, i: &Interface) -> String {
    let mut o = format!("{HEADER}[Match]\nName={}\n", i.name);
    if let Some(m) = i.mtu {
        o += &format!("\n[Link]\nMTUBytes={m}\n");
    }
    o += "\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nLLMNR=no\nMulticastDNS=no\n";
    match i.address {
        None => o += "DHCP=ipv4\n\n[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\nUseDomains=no\n",
        Some(a) => {
            o += &format!("Address={a}\n");
            for r in c.routes.iter().filter(|r| a.range().contains(r.gateway)) {
                o += &format!("\n[Route]\nDestination={}\nGateway={}\n", r.destination, r.gateway);
                if let Some(m) = r.metric {
                    o += &format!("Metric={m}\n");
                }
            }
        }
    }
    o
}

fn kea(c: &Config) -> String {
    let mut subnets = Vec::new();
    for (n, d) in c.dhcp.iter().enumerate() {
        let Some(own) = c.interfaces.iter().find(|i| i.name == d.interface).and_then(|i| i.address) else { continue };
        let dns = if d.dns.is_empty() { vec![own.addr] } else { d.dns.clone() };
        let dns: Vec<_> = dns.iter().map(|a| a.to_string()).collect();
        let mut options = vec![
            json!({"name": "routers", "data": d.gateway.unwrap_or(own.addr)}),
            json!({"name": "domain-name-servers", "data": dns.join(", ")}),
        ];
        options.extend(d.domain.as_ref().map(|x| json!({"name": "domain-name", "data": x})));
        let reservations = d.reservations.iter().map(|r| {
            let mut v = json!({"hw-address": r.mac, "ip-address": r.ip});
            if let Some(h) = &r.hostname {
                v["hostname"] = json!(h);
            }
            v
        });
        subnets.push(json!({
            "id": n + 1,
            "subnet": own.network(),
            "interface": d.interface,
            "pools": d.ranges.iter().map(|r| json!({"pool": r})).collect::<Vec<_>>(),
            "option-data": options,
            "reservations": reservations.collect::<Vec<_>>(),
            "valid-lifetime": d.lease_seconds,
            "renew-timer": d.lease_seconds / 2,
            "rebind-timer": u64::from(d.lease_seconds) * 7 / 8,
        }));
    }
    let v = json!({"Dhcp4": {
        "interfaces-config": {
            "interfaces": c.dhcp.iter().map(|d| &d.interface).collect::<Vec<_>>(),
            "service-sockets-max-retries": 15,
            "service-sockets-retry-wait-time": 2000,
        },
        "lease-database": {"type": "memfile", "persist": true, "name": "/var/lib/kea/dhcp4.leases", "lfc-interval": 3600},
        "host-reservation-identifiers": ["hw-address"],
        // One lease per MAC, which rules for DHCP clients rely on.
        "match-client-id": false,
        "authoritative": true,
        "subnet4": subnets,
        "loggers": [{"name": "kea-dhcp4", "severity": "INFO", "output-options": [{"output": "stdout"}]}],
    }});
    format!("{v:#}\n")
}

/// The firewall rules decide which interfaces may ask, so Unbound accepts all.
fn unbound(c: &Config) -> String {
    let mut o = String::from(HEADER);
    o += r#"server:
  interface: 0.0.0.0
  interface-automatic: yes
  access-control: 0.0.0.0/0 allow
  do-ip6: no
  do-daemonize: no
  username: ""
  chroot: ""
  directory: "/var/lib/unbound"
  pidfile: ""
  use-syslog: no
  hide-identity: yes
  hide-version: yes
  prefetch: yes
  auto-trust-anchor-file: "/var/lib/unbound/root.key"
"#;
    for z in &c.dns.zones {
        o += &format!("  domain-insecure: \"{}\"\n", z.domain);
        if z.domain.to_string().to_lowercase().ends_with(".in-addr.arpa") {
            o += &format!("  local-zone: \"{}\" nodefault\n", z.domain);
        }
    }
    for r in &c.dns.records {
        o += &format!("  local-data: \"{}. IN A {}\"\n  local-data-ptr: \"{} {}\"\n", r.name, r.ip, r.ip, r.name);
    }
    o += "remote-control:\n  control-enable: yes\n  control-interface: /run/phoenix-unbound/control\n";
    let mut forward = |name: &str, servers: &[std::net::Ipv4Addr]| {
        let _ = writeln!(o, "forward-zone:\n  name: \"{name}\"");
        for s in servers {
            let _ = writeln!(o, "  forward-addr: {s}");
        }
    };
    for z in &c.dns.zones {
        forward(&z.domain.to_string(), &z.servers);
    }
    if !c.dns.forwarders.is_empty() {
        forward(".", &c.dns.forwarders);
    }
    o
}

fn chrony(c: &Config) -> String {
    let servers: String = c.ntp.iter().map(|s| format!("server {s} iburst\n")).collect();
    format!("{HEADER}{servers}driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\ncmdport 0\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw1",
            "ntp": ["ntp.example.com"],
            "zones": [{"id": "lan", "name": "lan"}],
            "interfaces": [
                {"name": "tst0", "mode": "dhcp"},
                {"name": "tst1", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "mtu": 1400, "allow": ["dns", "dhcp"]}
            ],
            "routes": [{"destination": "10.5.0.0/16", "gateway": "10.1.0.254", "metric": 5}],
            "dhcp": [{"interface": "tst1", "ranges": ["10.1.0.100-10.1.0.200"], "domain": "lan.example.com",
                      "reservations": [{"mac": "00-50-56-00-00-0A", "ip": "10.1.0.5", "hostname": "nas"}]}],
            "dns": {"forwarders": ["192.0.2.53"],
                    "zones": [{"domain": "ipa.example.com", "servers": ["10.1.0.7"]}, {"domain": "1.10.in-addr.arpa", "servers": ["10.1.0.7"]}],
                    "records": [{"name": "fw1.lan.example.com", "ip": "10.1.0.1"}]}
        }))
        .unwrap()
    }

    #[test]
    fn network_files() {
        let c = full();
        assert_eq!(c.problems(), Vec::<String>::new());
        let lan = network(&c, &c.interfaces[1]);
        for want in ["MTUBytes=1400", "Address=10.1.0.1/24", "Destination=10.5.0.0/16\nGateway=10.1.0.254\nMetric=5"] {
            assert!(lan.contains(want), "{want} not in {lan}");
        }
        let wan = network(&c, &c.interfaces[0]);
        assert!(wan.contains("DHCP=ipv4") && !wan.contains("[Route]"), "{wan}");
    }

    #[test]
    fn files_are_readable_by_services() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.conf");
        assert!(put(&p, "x").unwrap());
        assert!(!put(&p, "x").unwrap(), "unchanged");
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644);
    }

    /// Lets nft, Kea and Unbound judge the files themselves.
    #[test]
    #[ignore = "needs root, run tests/run.sh"]
    fn services_accept_files() {
        let d = tempfile::tempdir().unwrap();
        let mut s = System { run: d.path().into(), network: d.path().into() };
        let e = s.check(&full()).unwrap_err();
        assert_eq!(e, "this machine has no interface tst0, tst1");
        for i in ["tst0", "tst1"] {
            run("ip", &["link", "add", i, "type", "dummy"]).unwrap();
        }
        assert!(adapters().unwrap().iter().any(|a| a.name == "tst1" && a.mac.len() == 17));
        s.check(&full()).unwrap();
        s.check(&Config::empty("phoenix".parse().unwrap())).unwrap();
        for i in ["tst0", "tst1"] {
            run("ip", &["link", "del", i]).unwrap();
        }
    }
}
