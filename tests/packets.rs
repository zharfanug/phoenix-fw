//! Checks the ruleset with real packets between network namespaces.
//!
//! ```text
//! client 10.1.0.2 --- lan0 [firewall] wan0 --- 198.51.100.2 server
//!                          dmz0 --- 10.2.0.2 web
//! ```
//! Needs root and network tools, so it only runs through tests/run.sh.

use phoenixd::{
    logs::{self, Filter, Names},
    lookup::{self, Question},
    model::{Action, Config, Protocol},
    nft::{self, Live},
    system,
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::HashMap,
    io::Write,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::Duration,
};

const HOSTS: [(&str, &str, &str); 3] = [("client", "lan0", "10.1.0"), ("web", "dmz0", "10.2.0"), ("server", "wan0", "198.51.100")];

fn run(cmd: &str) -> String {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(out.status.success(), "{cmd}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Stops the listeners when the test ends.
struct Net(Vec<Child>);

impl Drop for Net {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Net {
    fn new() -> Net {
        let mut net = Net(vec![]);
        for (ns, dev, ip) in HOSTS {
            run(&format!(
                "ip netns add {ns} && ip link add {dev} type veth peer name eth0 netns {ns} && ip addr add {ip}.1/24 dev {dev} && ip link set {dev} up \
                 && ip -n {ns} addr add {ip}.2/24 dev eth0 && ip -n {ns} link set eth0 up && ip -n {ns} link set lo up"
            ));
            // The server has no route back, so it only answers translated traffic.
            if ns != "server" {
                run(&format!("ip -n {ns} route add default via {ip}.1"));
            }
            for port in [80, 81] {
                let listen = [format!("TCP-LISTEN:{port},fork,reuseaddr"), format!("SYSTEM:echo {ns} $SOCAT_PEERADDR")];
                net.0.push(Command::new("ip").args(["netns", "exec", ns, "socat"]).args(listen).spawn().unwrap());
            }
        }
        for (ns, _, ip) in HOSTS {
            for port in [80, 81] {
                let up = (0..100).any(|_| {
                    sleep(Duration::from_millis(30));
                    !get(ns, &format!("{ip}.2"), port).is_empty()
                });
                assert!(up, "listener {ns}:{port} did not start");
            }
        }
        net
    }
}

thread_local! {
    /// The configuration in effect, to compare with the policy test.
    static LOADED: RefCell<Option<Config>> = const { RefCell::new(None) };
}

/// The policy test must say what the packets just showed.
fn compare(ns: &str, addr: &str, port: u16, got: &str) {
    let Some(c) = LOADED.with_borrow(|c| c.clone()) else { return };
    let ip = HOSTS.iter().find(|h| h.0 == ns).unwrap().2;
    let source = format!("{ip}.2").parse().unwrap();
    let set = run("nft list set ip phoenix dyn_vm");
    let members = set.contains("10.1.0.2").then(|| "10.1.0.2".parse().unwrap()).into_iter().collect();
    let q = Question { source, destination: addr.parse().unwrap(), protocol: Protocol::Tcp, port: Some(port) };
    let a = lookup::answer(&c, &HashMap::from([("vm".parse().unwrap(), members)]), q, system::route).unwrap();
    assert_eq!(a.action == Action::Allow, !got.is_empty(), "{ns} to {addr}:{port}: got {got:?}, predicted {a:?}");
    if let Some((_, seen)) = got.split_once(' ') {
        let seen_by_host = a.source_nat.map_or(Some(source), |n| n.address).unwrap();
        assert_eq!(seen, seen_by_host.to_string(), "{ns} to {addr}:{port}: {got:?}");
    }
}

/// Connects and returns the name of the answering host and the source address
/// it saw, or nothing if the connection failed.
fn get(ns: &str, addr: &str, port: u16) -> String {
    let to = format!("TCP:{addr}:{port},connect-timeout=1");
    let out = Command::new("ip")
        .args(["netns", "exec", ns, "socat", "-T2", "-", &to])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    let got: String = String::from_utf8(out.stdout).unwrap().trim().into();
    compare(ns, addr, port, &got);
    got
}

fn ping(ns: &str, addr: &str) -> bool {
    Command::new("ip").args(["netns", "exec", ns, "ping", "-qc1", "-W1", addr]).stdout(Stdio::null()).status().unwrap().success()
}

fn load(v: &Value, live: &Live) {
    let c: Config = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(c.problems(), Vec::<String>::new());
    let rules = nft::render(&c, live);
    let mut p = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(rules.as_bytes()).unwrap();
    assert!(p.wait().unwrap().success(), "nft rejected:\n{rules}");
    run("conntrack -F 2>/dev/null");
    LOADED.set(Some(c));
}

fn base() -> Value {
    let any = json!(["any"]);
    json!({
        "hostname": "fw",
        "zones": [{"id": "lan", "name": "lan"}, {"id": "dmz", "name": "dmz"}, {"id": "wan", "name": "wan"}, {"id": "void", "name": "void"}],
        "interfaces": [
            {"name": "lan0", "zone": "lan", "mode": "static", "address": "10.1.0.1/24", "allow": ["ping"]},
            {"name": "dmz0", "zone": "dmz", "mode": "static", "address": "10.2.0.1/24"},
            {"name": "wan0", "zone": "wan", "mode": "static", "address": "198.51.100.1/24"}
        ],
        "addresses": [
            {"id": "public", "name": "public", "type": "network", "value": "198.51.100.1"},
            {"id": "net", "name": "net", "type": "network", "value": "10.1.0.0/16"},
            {"id": "one", "name": "one", "type": "network", "value": "10.1.0.2"},
            {"id": "vm", "name": "vm", "type": "mac", "value": "00:50:56:00:00:01"}
        ],
        "address_groups": [{"id": "inner", "name": "inner", "members": ["net", "one"]}, {"id": "outer", "name": "outer", "members": ["inner"]}],
        "services": [{"id": "http", "name": "http", "protocol": "tcp", "ports": "80"}, {"id": "alt", "name": "alt", "protocol": "tcp", "ports": "8080"}],
        "policy": [
            {"id": "out", "name": "out", "from": ["lan"], "to": ["wan"], "source": ["outer"], "destination": any, "services": ["http"], "action": "allow", "log": true},
            {"id": "pub", "name": "pub", "from": any, "to": ["dmz"], "source": any, "destination": ["public"], "services": ["alt"], "action": "allow"}
        ],
        "nat": [
            {"id": "pub", "name": "pub", "from": any, "to": any, "source": any, "destination": ["public"], "services": ["alt"], "dnat": "10.2.0.2", "dnat_port": 80},
            {"id": "out", "name": "out", "from": ["lan"], "to": ["wan"], "source": any, "destination": any, "services": any, "snat": "interface"}
        ]
    })
}

/// The sessions a rule logs, with their translation and size.
fn traffic_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs.db");
    let config: Config = serde_json::from_value(base()).unwrap();
    let mut names = Some(Names::new(&config));
    logs::collect(&path, Default::default(), move || names.take()).unwrap();
    sleep(Duration::from_millis(500));

    assert_eq!(get("client", "198.51.100.2", 80), "server 198.51.100.1");
    assert_eq!(get("client", "198.51.100.2", 81), "");
    assert_eq!(get("server", "198.51.100.1", 8080), "web 198.51.100.2", "a rule without logging");
    run("conntrack -F 2>/dev/null");
    let find = |f: &Filter| logs::search(&path, f).unwrap();
    let done = (0..50).any(|_| {
        sleep(Duration::from_millis(100));
        find(&Filter::default()).iter().any(|s| s.action == "allow" && !s.open)
    });
    let all = find(&Filter::default());
    assert!(done, "{all:?}");
    let allowed = find(&Filter { action: Some("allow".into()), ..Filter::default() });
    let [s] = &allowed[..] else { panic!("{allowed:?}") };
    assert_eq!((s.rule.as_str(), s.from.as_str(), s.to.as_str(), s.protocol.as_str()), ("out", "lan", "wan", "tcp"));
    assert_eq!((s.source.to_string().as_str(), s.destination_port), ("10.1.0.2", 80));
    assert_eq!(s.nat_source.map(|a| a.to_string()).as_deref(), Some("198.51.100.1"));
    assert!(s.nat_destination.is_none() && s.sent > 100 && s.received > 100, "{s:?}");
    let denied = find(&Filter { port: Some(81), ..Filter::default() });
    assert!(!denied.is_empty() && denied.iter().all(|s| s.rule == "default" && s.action == "deny" && !s.open), "{denied:?}");
    assert!(all.iter().all(|s| s.destination_port != 8080), "{all:?}");
}

#[test]
#[ignore = "needs root, run tests/run.sh"]
fn packets() {
    let _net = Net::new();
    let (none, server) = (Live::default(), "198.51.100.2");

    load(&base(), &none);
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "allowed, source translated");
    assert!(run("nft list counter ip phoenix rule_out").contains("packets 1 "), "a rule counts sessions");
    assert_eq!(get("client", server, 81), "", "other port");
    assert_eq!(get("client", "10.2.0.2", 80), "", "between zones without a rule");
    assert_eq!(get("server", "198.51.100.1", 8080), "web 198.51.100.2", "published port keeps the source");
    assert_eq!(get("client", "198.51.100.1", 8080), "web 10.1.0.2", "published port from inside");
    assert_eq!(get("server", "10.2.0.2", 80), "", "published host by its real address");
    assert!(ping("client", "10.1.0.1"), "ping is allowed on lan");
    assert!(!ping("web", "10.2.0.1"), "ping is not allowed on dmz");

    traffic_log();

    // Objects bound to a MAC follow their set, without a commit.
    let mut c = base();
    c["policy"][0]["source"] = json!(["vm"]);
    load(&c, &none);
    assert_eq!(get("client", server, 80), "", "no lease");
    run("nft add element ip phoenix dyn_vm '{ 10.1.0.2 }'");
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "lease");
    run("nft delete element ip phoenix dyn_vm '{ 10.1.0.2 }'");
    assert_eq!(get("client", server, 80), "", "lease ended");
    let mut live = Live::default();
    live.members.insert("vm".parse().unwrap(), ["10.1.0.2".parse().unwrap()].into());
    live.hits = system::hits().unwrap();
    assert_eq!(live.hits["rule_out"], 1);
    load(&c, &live);
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "members survive a commit");
    assert_eq!(system::hits().unwrap()["rule_out"], 2, "counts survive a commit");

    // The first matching rule decides.
    let mut c = base();
    let mut block = c["policy"][0].clone();
    block["id"] = json!("block");
    block["name"] = json!("block");
    block["action"] = json!("deny");
    c["policy"].as_array_mut().unwrap().insert(0, block);
    load(&c, &none);
    assert_eq!(get("client", server, 80), "", "blocked first");
    c["policy"][0]["disabled"] = json!(true);
    load(&c, &none);
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "disabled rule");

    // A zone without interfaces matches nothing, not everything.
    let mut c = base();
    c["policy"][0]["from"] = json!(["void"]);
    load(&c, &none);
    assert_eq!(get("client", server, 80), "", "empty zone");

    // An interface without a zone forwards nothing, even if a rule says "any".
    let mut c = base();
    c["policy"] = json!([{"id": "all", "name": "all", "from": ["any"], "to": ["any"], "source": ["any"], "destination": ["any"], "services": ["any"], "action": "allow"}]);
    load(&c, &none);
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "any zone");
    assert_eq!(get("client", "10.2.0.2", 80), "web 10.1.0.2", "any zone");
    c["interfaces"][0].as_object_mut().unwrap().remove("zone");
    load(&c, &none);
    assert_eq!(get("client", server, 80), "", "from management");
    c["interfaces"][0]["zone"] = json!("lan");
    c["interfaces"][1].as_object_mut().unwrap().remove("zone");
    load(&c, &none);
    assert_eq!(get("client", "10.2.0.2", 80), "", "to management");

    // A missing adapter must not stop the other rules.
    let mut c = base();
    c["interfaces"].as_array_mut().unwrap().push(json!({"name": "gone0", "zone": "void", "mode": "dhcp"}));
    let mut live = Live::default();
    live.missing.insert("gone0".parse().unwrap());
    load(&c, &live);
    assert_eq!(get("client", server, 80), "server 198.51.100.1", "missing adapter");
}
