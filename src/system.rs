//! Writes the configuration of every service and reloads what changed.
//!
//! All files live under `/run`. They are written again at each boot from the
//! running version, so a stale file can never win.

use crate::{
    accounts::random_text,
    apps::Classes,
    devices::with_devices,
    guard, ha, ids, leases, limits, lists,
    lookup::Hop,
    model::*,
    nft::{self, Live},
    ospf, proxy,
    store::{Apply, Secrets, now},
    tls, wireguard,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write,
    fs,
    io::{self, Write as _},
    net::Ipv4Addr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

const HEADER: &str = "# Written by phoenixd. Changes are lost at the next commit.\n";

pub struct System {
    /// Files of phoenixd and the services it runs.
    run: PathBuf,
    /// Files of systemd-networkd.
    network: PathBuf,
    leases: PathBuf,
    /// Which firewall of a pair this is.
    node: u8,
    /// Whether the services of the active firewall run.
    active: bool,
    /// The configuration in effect, as this firewall sees it.
    current: Option<Config>,
    /// How sessions are sorted for the rules in effect.
    classes: Arc<Mutex<Arc<Classes>>>,
    secrets: Secrets,
    /// Services do not have them yet.
    new_secrets: bool,
    /// What the rules and the resolver know of the leases.
    members: HashMap<Id, BTreeSet<Ipv4Addr>>,
    names: BTreeMap<String, Ipv4Addr>,
    /// When to set everything again, in case a service lost it.
    repeat_at: u64,
    /// Attackers whose packets are dropped.
    blocked: BTreeSet<Range>,
    /// Which change of the lists from the web the ruleset has.
    lists_seen: u64,
    /// Which rules Suricata has.
    rules_seen: u64,
    /// Everyone on the list, also those whom the configuration spares.
    wanted: BTreeSet<Range>,
    /// How often sites asked for missing certificates, and when to ask again.
    acme_attempt: u32,
    acme_at: u64,
}

impl Default for System {
    fn default() -> Self {
        System {
            run: "/run/phoenix".into(),
            network: "/run/systemd/network".into(),
            leases: leases::DIR.into(),
            node: 1,
            active: true,
            current: None,
            classes: Arc::new(Mutex::new(Arc::new(Classes::new(&Config::empty("phoenix".parse().expect("a valid name")))))),
            secrets: Secrets::default(),
            new_secrets: false,
            members: HashMap::new(),
            names: BTreeMap::new(),
            repeat_at: 0,
            blocked: BTreeSet::new(),
            lists_seen: 0,
            rules_seen: ids::changes(),
            wanted: BTreeSet::new(),
            acme_attempt: 0,
            acme_at: 0,
        }
    }
}

impl System {
    /// For [`crate::apps::run`]. Changes with each commit.
    pub fn classes(&self) -> Arc<Mutex<Arc<Classes>>> {
        self.classes.clone()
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
        .filter(|i| i["link_type"] == "ether" && !limits::is_detour(&text(&i["ifname"])))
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

pub(crate) fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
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

/// Asks the kernel for the way to an address.
pub fn route(to: Ipv4Addr) -> Result<Hop, String> {
    let v: Value =
        serde_json::from_str(&run("ip", &["-j", "route", "get", &to.to_string()]).map_err(|_| format!("there is no route to {to}"))?)
            .map_err(|e| format!("ip: {e}"))?;
    let r = &v[0];
    Ok(Hop {
        interface: r["dev"].as_str().ok_or_else(|| format!("there is no route to {to}"))?.into(),
        local: r["type"] == "local",
        own: r["prefsrc"].as_str().and_then(|a| a.parse().ok()),
    })
}

/// Those who scan ports, as the ruleset noticed. It then forgets them.
pub fn take_scanners() -> Result<Vec<Ipv4Addr>, String> {
    let v: serde_json::Value =
        serde_json::from_str(&run("nft", &["-j", "list", "set", "ip", "phoenix", nft::SCANNERS])?).map_err(|e| format!("nft: {e}"))?;
    let set = v["nftables"].as_array().into_iter().flatten().find_map(|x| x.get("set"));
    let all = set.and_then(|s| s["elem"].as_array()).into_iter().flatten();
    // With a time limit it is {"elem": {"val": "192.0.2.1", ...}}.
    let address = |e: &serde_json::Value| e.as_str().or_else(|| e["elem"]["val"].as_str())?.parse().ok();
    let all: Vec<Ipv4Addr> = all.filter_map(address).collect();
    if !all.is_empty() {
        run("nft", &["flush", "set", "ip", "phoenix", nft::SCANNERS])?;
    }
    Ok(all)
}

/// What the kernel knows about the peers of all tunnels.
pub fn vpn_peers() -> Result<HashMap<(String, String), wireguard::Seen>, String> {
    run("wg", &["show", "all", "dump"]).map(|t| wireguard::read_dump(&t))
}

/// What OSPF knows: neighbours and the routes learned from them.
pub fn ospf_state() -> Result<(Vec<ospf::Neighbour>, Vec<ospf::Learned>), String> {
    let json = |t: String| if t.trim().is_empty() { Ok(Value::Null) } else { serde_json::from_str(&t).map_err(|e| format!("OSPF: {e}")) };
    let ask = || run("vtysh", &["--vty_socket", "/run/phoenix-frr", "-d", "ospfd", "-c", "show ip ospf neighbor json"]);
    // New settings restart it, and then it does not answer for a moment.
    let mut seen = ask();
    for _ in 0..10 {
        if seen.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
        seen = ask();
    }
    let seen = seen.map_err(|_| "OSPF does not answer")?;
    let routes = run("ip", &["-j", "route", "show", "proto", "ospf"])?;
    Ok((ospf::neighbours(&json(seen)?), ospf::routes(&json(routes)?)))
}

/// Finds peers again whose name has a new address.
pub fn follow_vpn_names(c: &Config) -> Result<(), String> {
    if c.peers.iter().all(|p| p.endpoint.is_none()) {
        return Ok(());
    }
    for (tunnel, key, address) in wireguard::lost_names(c, &vpn_peers()?, now()) {
        run("wg", &["set", &tunnel, "peer", &key, "endpoint", &address.to_string()])?;
    }
    Ok(())
}

/// Restarts the machine.
pub fn restart() -> Result<(), String> {
    run("systemctl", &["reboot"]).map(drop)
}

/// Commands that phoenix-role also runs.
const TUNNELS_UP: &str = "tunnels.up";
const TUNNELS_DOWN: &str = "tunnels.down";

const KEA: &str = "phoenix-kea";
const CONNTRACKD: &str = "phoenix-conntrackd";
const KEEPALIVED: &str = "phoenix-keepalived";
const ZEBRA: &str = "phoenix-zebra";
const OSPFD: &str = "phoenix-ospfd";
const TRAEFIK: &str = "phoenix-traefik";
const CROWDSEC: &str = "phoenix-crowdsec";

/// Which services run besides ours, and whether this configuration needs them.
fn services(c: &Config, active: bool) -> [(&'static str, bool); 10] {
    let ha = c.ha.link.is_some();
    let ospf = active && !c.ospf_interfaces.is_empty();
    [
        ("phoenix-unbound", true),
        ("phoenix-chrony", !c.ntp.is_empty()),
        (KEA, active && !c.dhcp.is_empty()),
        (CONNTRACKD, ha),
        (KEEPALIVED, ha),
        (ZEBRA, ospf),
        (OSPFD, ospf),
        (TRAEFIK, active && proxy::is_on(c)),
        (CROWDSEC, active && guard::is_on(c)),
        (ids::SERVICE, active && ids::is_on(c)),
    ]
}

/// Needed services that do not run.
pub fn stopped(c: &Config, active: bool) -> Result<Vec<String>, String> {
    let wanted: Vec<_> = services(c, active).into_iter().filter(|(_, w)| *w).map(|(unit, _)| unit).collect();
    // It fails when one does not run, and still prints all states.
    let out = Command::new("systemctl").arg("is-active").args(&wanted).output().map_err(|e| format!("systemctl: {e}"))?;
    let states = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(wanted.iter().zip(states.lines()).filter(|(_, s)| *s != "active").map(|(unit, _)| unit.to_string()).collect())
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

    fn keepalived(&self) -> PathBuf {
        self.run.join("keepalived.conf")
    }
    fn conntrackd(&self) -> PathBuf {
        self.run.join("conntrackd.conf")
    }
    fn ha(&self) -> PathBuf {
        self.run.join("ha")
    }

    /// Creates, changes and removes tunnels. Those that stay keep their
    /// connections.
    fn set_tunnels(&mut self, c: &Config, active: bool) -> Result<(), String> {
        let c = &with_devices(c, &self.secrets.devices);
        let list = run("ip", &["-j", "link", "show", "type", "wireguard"])?;
        // It prints nothing at all when there are none.
        let list: Vec<Value> = if list.trim().is_empty() { vec![] } else { serde_json::from_str(&list).map_err(|e| format!("ip: {e}"))? };
        let present: HashSet<&str> = list.iter().filter_map(|l| l["ifname"].as_str()).filter(|n| n.parse::<TunnelName>().is_ok()).collect();
        let wanted: HashSet<String> = c.tunnels.iter().map(|t| t.name.to_string()).collect();
        for name in present.iter().filter(|n| !wanted.contains(**n)) {
            run("ip", &["link", "delete", name])?;
        }
        let mut changed = false;
        for t in &c.tunnels {
            let name = t.name.to_string();
            if !present.contains(name.as_str()) {
                run("ip", &["link", "add", &name, "type", "wireguard"])?;
                changed = true;
            }
            let path = self.run.join(format!("{name}.key"));
            let write = || {
                let _ = fs::remove_file(&path);
                let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
                f.write_all(wireguard::settings(c, t, &self.secrets.vpn_key).as_bytes())
            };
            write().map_err(|e| format!("{}: {e}", path.display()))?;
            let result = run("wg", &["syncconf", &name, &path.to_string_lossy()]);
            let _ = fs::remove_file(&path);
            result?;
        }
        for (name, text) in [(TUNNELS_UP, wireguard::up(c)), (TUNNELS_DOWN, wireguard::down(c))] {
            changed |= put(&self.run.join(name), &text).map_err(|e| format!("{name}: {e}"))?;
        }
        if changed { self.switch_tunnels(active) } else { Ok(()) }
    }

    /// Changes what OSPF says. Neighbours start over then.
    fn set_ospf(&self, c: &Config, active: bool) -> Result<(), String> {
        let Some(text) = ospf::settings(c, &self.secrets.ospf_password) else {
            return run("systemctl", &["stop", OSPFD, ZEBRA]).map(drop);
        };
        let path = self.run.join("ospfd.conf");
        let changed = put_secret(&path, &text, "frr")?;
        if !active {
            return run("systemctl", &["stop", OSPFD, ZEBRA]).map(drop);
        }
        run("systemctl", &["start", ZEBRA])?;
        run("systemctl", &[if changed { "restart" } else { "start" }, OSPFD]).map(drop)
    }

    /// Publishes the web sites. Traefik follows changes of sites by itself, so
    /// open connections stay.
    fn set_sites(&self, c: &Config, active: bool) -> Result<(), String> {
        if !proxy::is_on(c) {
            return run("systemctl", &["stop", TRAEFIK]).map(drop);
        }
        let (fixed, dynamic, ca) = (self.run.join("traefik.yaml"), self.run.join("sites.yaml"), self.run.join("acme-ca.pem"));
        let io = |e: io::Error| format!("write settings of sites: {e}");
        put_secret(&dynamic, &proxy::dynamic(c, &self.secrets.keys, self.acme_attempt), "traefik")?;
        let changed = put(&ca, &c.proxy.acme_ca).map_err(io)? | put(&fixed, &proxy::fixed(c, &dynamic, &ca)).map_err(io)?;
        let verb = match (active, changed) {
            (false, _) => "stop",
            (true, true) => "restart",
            (true, false) => "start",
        };
        run("systemctl", &[verb, TRAEFIK]).map(drop)
    }

    /// Runs CrowdSec if something needs it.
    fn set_guard(&self, c: &Config, active: bool) -> Result<(), String> {
        if !guard::is_on(c) {
            return run("systemctl", &["stop", CROWDSEC]).map(drop);
        }
        let dir = self.run.join(guard::DIR);
        let failed = |e: io::Error| format!("write settings of CrowdSec: {e}");
        fs::create_dir_all(&dir).map_err(failed)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).map_err(failed)?;
        let mut changed = false;
        if guard::key(&self.run).is_empty() {
            changed |= put_secret(&dir.join("key"), &random_text(), "crowdsec")?;
        }
        let rules = std::env::var("PHOENIX_CROWDSEC_RULES").map_err(|_| "PHOENIX_CROWDSEC_RULES must name the rules of CrowdSec")?;
        for (name, text) in guard::files(c, &rules, &dir) {
            changed |= put(&dir.join(name), &text).map_err(failed)?;
        }
        let verb = match (active, changed) {
            (false, _) => "stop",
            (true, true) => "restart",
            (true, false) => "start",
        };
        // It takes some seconds, and an alert tells if it does not run.
        run("systemctl", &["--no-block", verb, CROWDSEC]).map(drop)
    }

    /// Runs Suricata if there is a zone to look at.
    fn set_detection(&self, c: &Config, active: bool) -> Result<(), String> {
        if !ids::is_on(c) {
            return run("systemctl", &["stop", ids::SERVICE]).map(drop);
        }
        let failed = |e: io::Error| format!("write settings of Suricata: {e}");
        // Without a file it does not start. Fetching the rules may take a while.
        if !Path::new(ids::RULES).exists() {
            lists::write(ids::RULES.as_ref(), "").map_err(failed)?;
        }
        let share = std::env::var("PHOENIX_SURICATA").map_err(|_| "PHOENIX_SURICATA must name the files of Suricata")?;
        let there = |n: &Nic| Path::new("/sys/class/net").join(n.to_string()).exists();
        let mut changed = false;
        for (name, text) in ids::files(c, &share, there) {
            changed |= put(&self.run.join(name), &text).map_err(failed)?;
        }
        let verb = match (active, changed) {
            (false, _) => "stop",
            (true, true) => "restart",
            (true, false) => "start",
        };
        // It takes some seconds. Traffic does not wait for it.
        run("systemctl", &["--no-block", verb, ids::SERVICE]).map(drop)
    }

    /// Uses rules that were fetched again.
    fn follow_rules(&mut self) -> Result<(), String> {
        if ids::changes() != self.rules_seen {
            self.rules_seen = ids::changes();
            if self.active && self.current.as_ref().is_some_and(ids::is_on) {
                run("systemctl", &["--no-block", "restart", ids::SERVICE])?;
            }
        }
        Ok(())
    }

    /// Takes over lists from the web that were fetched again.
    fn follow_lists(&mut self) -> Result<(), String> {
        let (Some(c), new) = (&self.current, lists::changes()) else { return Ok(()) };
        if new == self.lists_seen {
            return Ok(());
        }
        let mut text = String::new();
        for (id, all) in lists::read(c, lists::DIR.as_ref()) {
            let set = nft::dynamic_set(&id);
            text += &format!("flush set ip phoenix {set}\n");
            if !all.is_empty() {
                text += &format!("add element ip phoenix {set} {{ {} }}\n", nft::join(all));
            }
        }
        if !text.is_empty() {
            let file = self.run.join("lists.nft");
            put(&file, &text).map_err(|e| format!("write address lists: {e}"))?;
            run("nft", &["-f", &file.to_string_lossy()])?;
        }
        self.lists_seen = new;
        Ok(())
    }

    /// Drops who is on the list now, and nobody else.
    fn follow_blocked(&mut self) -> Result<(), String> {
        let Some(c) = &self.current else { return Ok(()) };
        let new = guard::dropped(c, &self.wanted);
        if new == self.blocked || !nft::has_zones(c) {
            return Ok(());
        }
        let mut text = String::from("flush set ip phoenix blocked\n");
        if !new.is_empty() {
            text += &format!("add element ip phoenix blocked {{ {} }}\n", nft::join(merge_ranges(new.iter().copied())));
        }
        // It can be too long for an argument.
        let file = self.run.join("blocked.nft");
        put(&file, &text).map_err(|e| format!("write blocked addresses: {e}"))?;
        run("nft", &["-f", &file.to_string_lossy()])?;
        for r in new.difference(&self.blocked) {
            // Sessions on the fast path do not meet the rule. This fails when
            // there are none.
            let size = u64::from(r.last.to_bits()) - u64::from(r.first.to_bits()) + 1;
            let _ = run("conntrack", &["-D", "-s", &format!("{}/{}", r.first, 32 - size.ilog2())]);
        }
        self.blocked = new;
        Ok(())
    }

    fn switch_tunnels(&self, active: bool) -> Result<(), String> {
        let file = self.run.join(if active { TUNNELS_UP } else { TUNNELS_DOWN });
        run("ip", &["-batch", &file.to_string_lossy()]).map(drop)
    }

    /// What keepalived last decided.
    fn is_active(&self, c: &Config) -> bool {
        c.ha.link.is_none() || ha::is_set(&self.ha(), ha::ACTIVE)
    }

    /// Starts what only the active firewall runs, or stops it.
    fn follow_role(&mut self) -> Result<(), String> {
        let Some(c) = &self.current else { return Ok(()) };
        let active = self.is_active(c);
        if active != self.active {
            for (unit, wanted) in
                services(c, active).into_iter().filter(|(u, _)| [KEA, ZEBRA, OSPFD, TRAEFIK, CROWDSEC, ids::SERVICE].contains(u))
            {
                run("systemctl", &[if wanted { "start" } else { "stop" }, unit])?;
            }
            // phoenix-role did it as well, unless it was too early.
            self.switch_tunnels(active)?;
            self.active = active;
        }
        Ok(())
    }

    fn missing(c: &Config) -> Result<HashSet<Nic>, String> {
        let present: HashSet<String> = adapters()?.into_iter().map(|a| a.name).collect();
        Ok(c.interfaces.iter().map(|i| &i.name).filter(|n| !present.contains(&n.to_string())).cloned().collect())
    }

    fn network_file(&self, i: &Interface) -> PathBuf {
        self.network.join(format!("10-phoenix-{}.network", i.name))
    }

    /// Every generated file with its content.
    fn files(&self, c: &Config, live: &Live) -> BTreeMap<PathBuf, String> {
        let mut out = BTreeMap::from([
            (self.nft(), nft::render(c, live)),
            (self.kea(), kea(c)),
            (self.unbound(), unbound(c)),
            (self.chrony(), chrony(c)),
        ]);
        let notify = std::env::var("PHOENIX_ROLE").unwrap_or_else(|_| "/bin/true".into());
        let conf = ha::keepalived(c, self.node, &live.missing, &self.ha(), &notify);
        out.extend(conf.map(|t| (self.keepalived(), t)));
        out.extend(ha::conntrackd(c).map(|t| (self.conntrackd(), t)));
        for i in &c.interfaces {
            out.insert(self.network_file(i), network(c, i));
        }
        out
    }

    /// Follows the DHCP leases without a commit.
    fn follow_leases(&mut self, now: u64) -> Result<(), String> {
        let Some(c) = &self.current else { return Ok(()) };
        let leases = leases::read(&self.leases, now).map_err(|e| format!("DHCP leases: {e}"))?;
        let members = leases::members(c, &leases);
        let names = leases::names(c, &leases, &self.names);
        let repeat = now >= self.repeat_at;

        if !members.is_empty() && (repeat || members != self.members) {
            let mut cmd = String::new();
            for (id, m) in &members {
                let set = nft::dynamic_set(id);
                cmd += &format!("flush set ip phoenix {set}\n");
                if !m.is_empty() {
                    cmd += &format!("add element ip phoenix {set} {{ {} }}\n", nft::join(m));
                }
            }
            // One transaction, so a set is never empty in between.
            run("nft", &[&cmd])?;
            for (id, old) in &self.members {
                for ip in old.iter().filter(|ip| members.get(id).is_none_or(|new| !new.contains(ip))) {
                    // The next owner must not inherit sessions. This fails when
                    // there are none.
                    for side in ["-s", "-d"] {
                        let _ = run("conntrack", &["-D", side, &ip.to_string()]);
                    }
                }
            }
        }
        self.members = members;

        if repeat || names != self.names {
            let conf = self.unbound().to_string_lossy().into_owned();
            let control = |args: &[&str]| run("unbound-control", &[&["-c", &conf], args].concat());
            for (name, ip) in self.names.iter().filter(|(n, ip)| names.get(*n) != Some(ip)) {
                control(&["local_data_remove", &format!("{name}.")])?;
                control(&["local_data_remove", &reverse(*ip)])?;
            }
            for (name, ip) in names.iter().filter(|(n, ip)| repeat || self.names.get(*n) != Some(ip)) {
                control(&["local_data", &format!("{name}. 60 IN A {ip}")])?;
                control(&["local_data", &format!("{} 60 IN PTR {name}.", reverse(*ip))])?;
            }
            self.names = names;
        }
        if repeat {
            self.repeat_at = now + 60;
        }
        Ok(())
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

fn reverse(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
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

/// Writes a file that only one user can read. Returns whether the content is new.
fn put_secret(path: &Path, content: &str, user: &str) -> Result<bool, String> {
    if fs::read(path).is_ok_and(|now| now == content.as_bytes()) {
        return Ok(false);
    }
    let tmp = path.with_extension("new");
    let write = || {
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(content.as_bytes())
    };
    let failed = |e: io::Error| format!("{}: {e}", path.display());
    write().map_err(failed)?;
    run("chown", &[user, &tmp.to_string_lossy()])?;
    fs::rename(&tmp, path).map_err(failed)?;
    Ok(true)
}

impl Apply for System {
    fn check(&mut self, c: &Config) -> Result<(), String> {
        let c = &c.local(self.node);
        let missing = Self::missing(c)?;
        if !missing.is_empty() {
            let mut names: Vec<_> = missing.iter().map(Nic::to_string).collect();
            names.sort();
            return Err(format!("this machine has no interface {}", names.join(", ")));
        }
        if c.ha.link.is_some() {
            // keepalived tests whether they exist.
            ha::prepare(&self.ha())?;
        }
        if c.ospf.authenticate && !c.ospf_interfaces.is_empty() && self.secrets.ospf_password.is_empty() {
            return Err("OSPF: set the password first".into());
        }
        for x in proxy::used_certificates(c) {
            if !self.secrets.keys.contains_key(&tls::certificate_key_id(&x.chain)?) {
                return Err(format!("certificate \"{}\": add its private key first", x.name));
            }
        }
        let files = self.files(c, &Live::default());
        let mut errors = Vec::new();
        let tests = [
            (self.nft(), "nft", &["-c", "-f"][..]),
            (self.kea(), "kea-dhcp4", &["-t"]),
            (self.unbound(), "unbound-checkconf", &[]),
            (self.keepalived(), "keepalived", &["-t", "-f"]),
        ];
        for (path, cmd, args) in tests.into_iter().filter(|(p, ..)| files.contains_key(p)) {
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
        let c = &c.local(self.node);
        let io = |e: io::Error| format!("write service files: {e}");
        let leases = leases::read(&self.leases, now()).unwrap_or_default();
        self.blocked = guard::dropped(c, &self.wanted);
        self.lists_seen = lists::changes();
        let live = Live {
            missing: Self::missing(c)?,
            blocked: self.blocked.clone(),
            members: leases::members(c, &leases),
            lists: lists::read(c, lists::DIR.as_ref()),
            hits: hits().unwrap_or_default(),
        };
        let files = self.files(c, &live);
        fs::create_dir_all(&self.network).map_err(io)?;

        put(&self.nft(), &files[&self.nft()]).map_err(io)?;
        run("nft", &["-f", &self.nft().to_string_lossy()])?;
        *self.classes.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(Classes::new(c));
        run("hostname", &[&c.hostname.to_string()])?;

        if c.ha.link.is_some() {
            ha::prepare(&self.ha())?;
        } else {
            // It takes its addresses away, so before networkd sets them.
            run("systemctl", &["stop", KEEPALIVED])?;
        }
        let mut network = self.remove_old_networks(&files).map_err(io)?;
        let mut handed_over = Vec::new();
        for i in &c.interfaces {
            let path = self.network_file(i);
            let old = fs::read_to_string(&path).unwrap_or_default();
            if put(&path, &files[&path]).map_err(io)? {
                network = true;
            }
            // Later, its addresses are those that keepalived has set.
            if is_shared(c, i) && !old.contains(UNMANAGED) {
                handed_over.push(i);
            }
        }
        if network {
            run("networkctl", &["reload"])?;
        }
        for i in handed_over.into_iter().filter(|i| !live.missing.contains(&i.name)) {
            run("ip", &["addr", "flush", "dev", &i.name.to_string()])?;
        }
        for i in c.interfaces.iter().filter(|i| is_shared(c, i) && !live.missing.contains(&i.name)) {
            let name = i.name.to_string();
            let mtu = i.mtu.unwrap_or(1500).to_string();
            run("ip", &["link", "set", &name, "mtu", &mtu, "up"])?;
        }
        for a in adapters()? {
            limits::set(&a.name, c.interfaces.iter().find(|i| i.name.to_string() == a.name))?;
        }
        if let Some(a) = c.ha_link().and_then(|i| i.address) {
            await_address(&a.to_string());
        }
        self.active = self.is_active(c);
        self.set_tunnels(c, self.active)?;
        let paths = [self.unbound(), self.chrony(), self.kea(), self.conntrackd(), self.keepalived()];
        for (path, (unit, wanted)) in paths.into_iter().zip(services(c, self.active)) {
            let changed = files.get(&path).map_or(Ok(false), |f| put(&path, f)).map_err(io)?;
            // Kea binds to addresses, so it must follow network changes.
            let verb = match (wanted, changed || (network && unit == KEA)) {
                (false, _) => "stop",
                // Stopping it would make the other firewall take over.
                (true, true) if unit == KEEPALIVED => "reload-or-restart",
                (true, true) => "restart",
                (true, false) => "start",
            };
            // A pair works without copied sessions, and an alert tells if they
            // are not. A failed start must not fail the commit.
            let wait: &[&str] = if unit == CONNTRACKD { &["--no-block"] } else { &[] };
            run("systemctl", &[wait, &[verb, unit]].concat())?;
        }
        self.set_ospf(c, self.active)?;
        self.set_sites(c, self.active)?;
        self.set_guard(c, self.active)?;
        self.set_detection(c, self.active)?;
        self.acme_at = now() + 120;
        self.new_secrets = false;
        self.current = Some(c.clone());
        self.repeat_at = 0;
        Ok(())
    }

    fn refresh(&mut self, now: u64) -> Result<(), String> {
        self.follow_role()?;
        if self.new_secrets
            && let Some(c) = self.current.take()
        {
            let result = self
                .set_tunnels(&c, self.active)
                .and_then(|()| self.set_ospf(&c, self.active))
                .and_then(|()| self.set_sites(&c, self.active));
            self.current = Some(c);
            result.map_err(|e| format!("changing secrets of services failed: {e}"))?;
            self.new_secrets = false;
        }
        if now >= self.acme_at {
            // Authorities allow five failures in an hour.
            self.acme_at = now + 20 * 60;
            if let Some(c) = self.current.as_ref().filter(|c| self.active && proxy::is_waiting(c)) {
                self.acme_attempt += 1;
                self.set_sites(c, true)?;
            }
        }
        let blocked = self.follow_blocked().and(self.follow_lists()).and(self.follow_rules());
        self.follow_leases(now).and(blocked)
    }

    fn active(&self) -> bool {
        self.active
    }

    fn set_node(&mut self, node: u8) -> u8 {
        std::mem::replace(&mut self.node, node)
    }

    fn set_blocked(&mut self, all: BTreeSet<Range>) {
        self.wanted = all;
    }

    fn set_secrets(&mut self, s: Secrets) {
        if s != self.secrets {
            self.secrets = s;
            self.new_secrets = true;
        }
    }

    fn import_acme(&mut self, text: &str) -> Result<(), String> {
        if self.active || self.current.as_ref().is_none_or(|c| self.is_active(c)) {
            return Ok(());
        }
        put_secret(proxy::ACME_STORE.as_ref(), text, "traefik").map(drop)
    }

    fn import_leases(&mut self, text: &str) -> Result<(), String> {
        if self.active || self.current.as_ref().is_none_or(|c| self.is_active(c)) {
            return Ok(());
        }
        leases::import(&self.leases, text).map_err(|e| format!("copying DHCP leases: {e}"))
    }
}

/// networkd works in the background, and some services need the address to
/// start. Gives up after some seconds: an alert tells what is wrong.
fn await_address(address: &str) {
    for _ in 0..50 {
        if adapters().is_ok_and(|all| all.iter().any(|a| a.addresses.iter().any(|x| x == address))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!("the address {address} is still missing");
}

/// Whether the address of this interface belongs to the active one of a pair.
fn is_shared(c: &Config, i: &Interface) -> bool {
    c.ha.link.is_some() && i.zone.is_some()
}

const UNMANAGED: &str = "Unmanaged=yes";

fn network(c: &Config, i: &Interface) -> String {
    if is_shared(c, i) {
        return format!("{HEADER}[Match]\nName={}\n\n[Link]\n{UNMANAGED}\n", i.name);
    }
    let mut o = format!("{HEADER}[Match]\nName={}\n", i.name);
    if let Some(m) = i.mtu {
        o += &format!("\n[Link]\nMTUBytes={m}\n");
    }
    o += "\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nLLMNR=no\nMulticastDNS=no\n";
    if c.ha.link.as_ref() == Some(&i.name) {
        // The services on it must survive a restart of the other machine.
        o += "ConfigureWithoutCarrier=yes\nIgnoreCarrierLoss=yes\n";
    }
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
    if c.dns.unsigned {
        // Without the validator.
        o += "  module-config: \"iterator\"\n";
    }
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
        let mut s = System { run: d.path().into(), network: d.path().into(), ..System::default() };
        let e = s.check(&full()).unwrap_err();
        assert_eq!(e, "this machine has no interface tst0, tst1");
        for i in ["tst0", "tst1"] {
            run("ip", &["link", "add", i, "type", "dummy"]).unwrap();
        }
        assert!(adapters().unwrap().iter().any(|a| a.name == "tst1" && a.mac.len() == 17));
        s.check(&full()).unwrap();
        let mut pair = serde_json::to_value(full()).unwrap();
        pair["interfaces"][0] = json!({"name": "tst0", "mode": "static", "address": "10.9.0.1/30", "second_address": "10.9.0.2/30"});
        pair["ha"] = json!({"link": "tst0", "second_hostname": "fw2"});
        pair["tunnels"] = json!([{"name": "wg0", "zone": "lan", "address": "10.8.0.1/24", "port": 51820, "allow": ["ping"]}]);
        pair["ospf_interfaces"] = json!([{"interface": "wg0", "area": "0.0.0.0"}]);
        let pair: Config = serde_json::from_value(pair).unwrap();
        assert_eq!(pair.problems(), Vec::<String>::new());
        for node in [1, 2] {
            s.set_node(node);
            s.check(&pair).unwrap();
        }
        s.check(&Config::empty("phoenix".parse().unwrap())).unwrap();
        for i in ["tst0", "tst1"] {
            run("ip", &["link", "del", i]).unwrap();
        }
    }
}
