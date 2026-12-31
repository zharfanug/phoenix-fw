//! How the firewall itself is doing: load, alerts, and metrics for Prometheus.

use crate::{model::*, syslog, system};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::{Display, Write},
    fs,
    path::Path,
};

/// A trouble must be seen this often in a row before it is an alert, and be
/// absent as often before the alert is over.
const RAISE: u32 = 2;
const CLEAR: u32 = 3;
/// Seconds between two looks.
pub const INTERVAL: u64 = 10;

/// Used and total amount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Usage {
    pub used: u64,
    pub total: u64,
}

impl Usage {
    fn above(self, percent: u64) -> bool {
        self.used * 100 > self.total * percent
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Traffic {
    pub received_bytes: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub sent_packets: u64,
    pub received_dropped: u64,
    pub sent_dropped: u64,
    pub received_errors: u64,
    pub sent_errors: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Reading {
    pub uptime: u64,
    /// Seconds all processors together were busy since boot.
    pub cpu_seconds: f64,
    pub processors: usize,
    /// Average of the last minute.
    pub load: f64,
    pub memory: Usage,
    pub disk: Usage,
    pub sessions: Usage,
    pub interfaces: BTreeMap<String, Traffic>,
}

fn number<T: std::str::FromStr + Default>(path: impl AsRef<Path>) -> T {
    fs::read_to_string(path).ok().and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or_default()
}

/// Memory that programs cannot get, and all memory.
fn memory(meminfo: &str) -> Usage {
    let field = |name: &str| -> u64 {
        let line = meminfo.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
        line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    let total = field("MemTotal");
    Usage { used: total.saturating_sub(field("MemAvailable")), total }
}

/// Busy seconds from the first line of `/proc/stat`, in 1/100 s: user, nice,
/// system, idle, iowait, irq, softirq, steal. Guest time is part of user.
fn cpu_seconds(stat: &str) -> f64 {
    let fields = stat.lines().next().unwrap_or_default().split_whitespace().skip(1).take(8).enumerate();
    fields.filter(|(n, _)| ![3, 4].contains(n)).filter_map(|(_, v)| v.parse::<f64>().ok()).sum::<f64>() / 100.0
}

impl Reading {
    /// Looks now. What cannot be read is zero.
    pub fn take(c: &Config, data: &Path) -> Self {
        let disk = rustix::fs::statvfs(data).map(|s| {
            let block = s.f_frsize;
            Usage { used: s.f_blocks.saturating_sub(s.f_bavail) * block, total: s.f_blocks * block }
        });
        let traffic = |i: &Interface| {
            let n = |name: &str| number(format!("/sys/class/net/{}/statistics/{name}", i.name));
            let t = Traffic {
                received_bytes: n("rx_bytes"),
                sent_bytes: n("tx_bytes"),
                received_packets: n("rx_packets"),
                sent_packets: n("tx_packets"),
                received_dropped: n("rx_dropped"),
                sent_dropped: n("tx_dropped"),
                received_errors: n("rx_errors"),
                sent_errors: n("tx_errors"),
            };
            (i.name.to_string(), t)
        };
        Reading {
            uptime: number::<f64>("/proc/uptime") as u64,
            cpu_seconds: cpu_seconds(&fs::read_to_string("/proc/stat").unwrap_or_default()),
            processors: std::thread::available_parallelism().map_or(1, usize::from),
            load: number("/proc/loadavg"),
            memory: memory(&fs::read_to_string("/proc/meminfo").unwrap_or_default()),
            disk: disk.unwrap_or_default(),
            sessions: Usage {
                used: number("/proc/sys/net/netfilter/nf_conntrack_count"),
                total: number("/proc/sys/net/netfilter/nf_conntrack_max"),
            },
            interfaces: c.interfaces.iter().map(traffic).collect(),
        }
    }
}

/// Everything that is wrong right now. Texts name the trouble without changing
/// details, because the same text means the same alert.
/// The standby firewall of a pair has no addresses in zones.
pub fn troubles(
    c: &Config,
    active: bool,
    r: &Reading,
    adapters: &[system::Adapter],
    stopped: &[String],
    syslog: &[syslog::Status],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in &c.interfaces {
        match adapters.iter().find(|a| a.name == i.name.to_string()) {
            None => out.insert(format!("interface {} is missing", i.name)),
            Some(a) if !a.up => out.insert(format!("interface {} has no link", i.name)),
            Some(a) if a.addresses.is_empty() && (active || i.zone.is_none()) => out.insert(format!("interface {} has no address", i.name)),
            Some(_) => false,
        };
    }
    out.extend(stopped.iter().map(|s| format!("service {s} is not running")));
    for (what, usage, limit) in [("disk", r.disk, 90), ("memory", r.memory, 90), ("session table", r.sessions, 80)] {
        if usage.above(limit) {
            out.insert(format!("the {what} is more than {limit} % full"));
        }
    }
    out.extend(syslog.iter().filter(|s| s.error.is_some()).map(|s| format!("syslog server {} cannot be reached", s.server)));
    out
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Alert {
    pub since: u64,
    pub text: String,
}

#[derive(Default)]
struct Seen {
    since: u64,
    active: bool,
    /// Looks in a row that spoke against the current state.
    count: u32,
}

#[derive(Default)]
pub struct Alerts(BTreeMap<String, Seen>);

impl Alerts {
    /// Takes the troubles of one look. Returns what became an alert, and what
    /// is over.
    pub fn update(&mut self, now: u64, troubles: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
        let (mut raised, mut over) = (vec![], vec![]);
        for t in troubles {
            self.0.entry(t.clone()).or_insert(Seen { since: now, ..Seen::default() });
        }
        self.0.retain(|text, s| {
            if troubles.contains(text) == s.active {
                s.count = 0;
                // Seen once and gone again.
                return s.active;
            }
            s.count += 1;
            if !s.active && s.count >= RAISE {
                (s.active, s.count) = (true, 0);
                raised.push(text.clone());
            } else if s.active && s.count >= CLEAR {
                over.push(text.clone());
                return false;
            }
            true
        });
        (raised, over)
    }

    pub fn active(&self) -> Vec<Alert> {
        self.0.iter().filter(|(_, s)| s.active).map(|(text, s)| Alert { since: s.since, text: text.clone() }).collect()
    }
}

/// The text format of Prometheus. `hits` are sessions by counter name.
pub fn metrics(
    c: &Config,
    version: u32,
    active: bool,
    r: &Reading,
    alerts: usize,
    hits: &HashMap<String, u64>,
    syslog: &[syslog::Status],
) -> String {
    let mut o = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, values: Vec<(String, &dyn Display)>| {
        let _ = writeln!(o, "# HELP phoenix_{name} {help}\n# TYPE phoenix_{name} {kind}");
        for (labels, v) in values {
            let _ = writeln!(o, "phoenix_{name}{labels} {v}");
        }
    };
    let none = String::new;
    let label = |k: &str, v: &str| format!("{{{k}=\"{}\"}}", v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"));

    metric("config_version", "gauge", "Number of the running version.", vec![(none(), &version)]);
    metric("active", "gauge", "1 if this firewall does the work, 0 on standby.", vec![(none(), &u8::from(active))]);
    metric("alerts", "gauge", "Active alerts.", vec![(none(), &alerts)]);
    metric("uptime_seconds", "gauge", "Time since boot.", vec![(none(), &r.uptime)]);
    metric("cpu_seconds_total", "counter", "Busy time of all processors.", vec![(none(), &r.cpu_seconds)]);
    metric("processors", "gauge", "Number of processors.", vec![(none(), &r.processors)]);
    metric("load1", "gauge", "Load average of the last minute.", vec![(none(), &r.load)]);
    for (name, help, u) in [
        ("memory", "Memory in bytes.", &r.memory),
        ("disk", "Disk space in bytes.", &r.disk),
        ("sessions", "Entries of the session table.", &r.sessions),
    ] {
        metric(&format!("{name}_used"), "gauge", help, vec![(none(), &u.used)]);
        metric(&format!("{name}_limit"), "gauge", help, vec![(none(), &u.total)]);
    }
    type Get = fn(&Traffic) -> &u64;
    let columns: [(&str, &str, Get); 8] = [
        ("received_bytes", "Bytes received.", |t| &t.received_bytes),
        ("sent_bytes", "Bytes sent.", |t| &t.sent_bytes),
        ("received_packets", "Packets received.", |t| &t.received_packets),
        ("sent_packets", "Packets sent.", |t| &t.sent_packets),
        ("received_dropped", "Received packets dropped.", |t| &t.received_dropped),
        ("sent_dropped", "Outgoing packets dropped.", |t| &t.sent_dropped),
        ("received_errors", "Damaged packets received.", |t| &t.received_errors),
        ("sent_errors", "Packets that could not be sent.", |t| &t.sent_errors),
    ];
    for (name, help, get) in columns {
        let values = r.interfaces.iter().map(|(i, t)| (label("interface", i), get(t) as &dyn Display)).collect();
        metric(&format!("interface_{name}_total"), "counter", help, values);
    }
    let rules =
        c.policy.iter().filter_map(|r| Some((label("rule", &r.name.to_string()), hits.get(&format!("rule_{}", r.id))? as &dyn Display)));
    metric("rule_sessions_total", "counter", "Sessions that met this rule since boot.", rules.collect());
    let denied = hits.get("default_deny").map(|n| (none(), n as &dyn Display));
    metric("default_deny_sessions_total", "counter", "Sessions that met no rule since boot.", denied.into_iter().collect());
    for (counter, name, help) in [
        ("blocked", "blocked_packets_total", "Packets dropped because they came from attackers."),
        ("limited", "limited_packets_total", "Packets dropped because their source started too much."),
    ] {
        metric(name, "counter", help, hits.get(counter).map(|n| (none(), n as &dyn Display)).into_iter().collect());
    }
    let lost = syslog.iter().map(|s| (label("server", &s.server), &s.dropped as &dyn Display));
    metric("syslog_dropped_total", "counter", "Messages lost because the server did not take them.", lost.collect());
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> Config {
        serde_json::from_value(json!({
            "hostname": "fw1",
            "interfaces": [{"name": "eth0", "mode": "dhcp"}, {"name": "eth1", "mode": "dhcp"}, {"name": "eth2", "mode": "dhcp"}, {"name": "eth3", "mode": "dhcp"}],
            "policy": [{"id": "r1", "name": "Web", "from": ["any"], "to": ["any"], "source": ["any"], "destination": ["any"], "services": ["any"], "action": "allow"}],
        }))
        .unwrap()
    }

    #[test]
    fn finds_troubles() {
        let adapter = |name: &str, up, address: &[&str]| system::Adapter {
            name: name.into(),
            mac: String::new(),
            up,
            addresses: address.iter().map(|a| a.to_string()).collect(),
        };
        let all = [adapter("eth0", true, &["10.0.0.1/24"]), adapter("eth1", false, &["10.0.0.1/24"]), adapter("eth2", true, &[])];
        let r = Reading { disk: Usage { used: 91, total: 100 }, memory: Usage { used: 90, total: 100 }, ..Reading::default() };
        let down = syslog::Status { server: "log".into(), error: Some("timed out".into()), ..Default::default() };
        let found: Vec<_> = troubles(&config(), true, &r, &all, &["phoenix-kea".into()], &[down]).into_iter().collect();
        assert_eq!(
            found,
            [
                "interface eth1 has no link",
                "interface eth2 has no address",
                "interface eth3 is missing",
                "service phoenix-kea is not running",
                "syslog server log cannot be reached",
                "the disk is more than 90 % full",
            ]
        );
    }

    #[test]
    fn alerts_do_not_flap() {
        let (mut a, bad, good) = (Alerts::default(), BTreeSet::from(["x".to_string()]), BTreeSet::new());
        let nothing = (vec![], vec![]);
        assert_eq!(a.update(1, &bad), nothing);
        assert_eq!(a.update(2, &good), nothing, "once is no alert");
        assert_eq!(a.update(3, &bad), nothing);
        assert_eq!(a.update(4, &bad), (vec!["x".to_string()], vec![]));
        assert_eq!(a.active(), [Alert { since: 3, text: "x".into() }]);
        for look in [&good, &good, &bad, &good, &good] {
            assert_eq!(a.update(5, look), nothing);
        }
        assert_eq!(a.active().len(), 1);
        assert_eq!(a.update(6, &good), (vec![], vec!["x".to_string()]));
        assert!(a.active().is_empty());
    }

    #[test]
    fn reads_the_kernel() {
        let u = memory("MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable:   400 kB\n");
        assert_eq!(u, Usage { used: 600 * 1024, total: 1000 * 1024 });
        assert_eq!(cpu_seconds("cpu  100 100 100 9999 9999 100 100 100 50 0\ncpu0 1"), 6.0);
        let r = Reading::take(&config(), Path::new("/"));
        assert!(r.uptime > 0 && r.cpu_seconds > 0.0 && r.disk.total > r.disk.used && r.memory.used > 0, "{r:?}");
    }

    #[test]
    fn metrics_text() {
        let c = config();
        let r =
            Reading { interfaces: [("eth0".to_string(), Traffic { sent_bytes: 7, ..Traffic::default() })].into(), ..Reading::default() };
        let text = metrics(&c, 4, true, &r, 1, &[("rule_r1".to_string(), 9), ("default_deny".to_string(), 2)].into(), &[]);
        for line in [
            "phoenix_config_version 4",
            "phoenix_active 1",
            "phoenix_interface_sent_bytes_total{interface=\"eth0\"} 7",
            "phoenix_rule_sessions_total{rule=\"Web\"} 9",
            "phoenix_default_deny_sessions_total 2",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} in\n{text}");
        }
    }
}
