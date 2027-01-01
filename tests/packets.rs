//! Checks the ruleset with real packets between network namespaces.
//!
//! ```text
//! client 10.1.0.2 --- lan0 [firewall] wan0 --- 198.51.100.2 server
//!                          dmz0 --- 10.2.0.2 web
//! ```
//! Needs root and network tools, so it only runs through tests/run.sh.

use phoenixd::{
    apps::{self, Classes},
    logs::{self, AppLog, Filter, Names},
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
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, LazyLock, Mutex},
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

/// How the loaded rules sort sessions.
static CLASSES: LazyLock<Mutex<Arc<Classes>>> =
    LazyLock::new(|| Mutex::new(Arc::new(Classes::new(&serde_json::from_value(base()).unwrap()))));

/// The policy test must say what the packets just showed.
fn compare(ns: &str, addr: &str, port: u16, got: &str) {
    let Some(c) = LOADED.with_borrow(|c| c.clone()) else { return };
    let ip = HOSTS.iter().find(|h| h.0 == ns).unwrap().2;
    let source = format!("{ip}.2").parse().unwrap();
    let set = run("nft list set ip phoenix dyn_vm");
    let members = set.contains("10.1.0.2").then(|| "10.1.0.2".parse().unwrap()).into_iter().collect();
    let q = Question { source, destination: addr.parse().unwrap(), protocol: Protocol::Tcp, port: Some(port), app: None };
    let a = lookup::answer(&c, &HashMap::from([("vm".parse().unwrap(), members)]), &HashMap::new(), q, system::route).unwrap();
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
    *CLASSES.lock().unwrap() = Arc::new(Classes::new(&c));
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
fn traffic_log(path: &Path) {
    assert_eq!(get("client", "198.51.100.2", 80), "server 198.51.100.1");
    assert_eq!(get("client", "198.51.100.2", 81), "");
    assert_eq!(get("server", "198.51.100.1", 8080), "web 198.51.100.2", "a rule without logging");
    run("conntrack -F 2>/dev/null");
    let find = |f: &Filter| logs::search(path, f).unwrap();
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
    let denied = find(&Filter { port: "81".parse().ok(), ..Filter::default() });
    assert!(!denied.is_empty() && denied.iter().all(|s| s.rule == "default" && s.action == "deny" && !s.open), "{denied:?}");
    assert!(all.iter().all(|s| s.destination_port != 8080), "{all:?}");
}

/// Sends a message from the client to a server that returns everything, and
/// tells how that went.
const TALK: &str = r#"
import socket, ssl, sys, time
kind, host, addr, port = sys.argv[1:]
def hello(name):
    out = ssl.MemoryBIO()
    c = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try: c.do_handshake()
    except ssl.SSLWantReadError: return out.read()
text = {"tls": lambda: hello(host), "http": lambda: f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
    "ssh": lambda: b"SSH-2.0-test\r\n", "junk": lambda: b"something else entirely"}[kind]()
udp = port == "53"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect((addr, int(port)))
    s.setsockopt(socket.SOL_TCP, socket.TCP_NODELAY, 1) if not udp else None
    # In two pieces, which phoenixd has to put together.
    s.sendall(text[:len(text) // 2]) if not udp else None
    time.sleep(0.05)
    s.sendall(text[len(text) // 2:] if not udp else text)
    got = b""
    while len(got) < len(text): got += s.recv(9999) or sys.exit("closed")
    s.sendall(b"more"); print("passes" if s.recv(9) == b"more" else "?")
except TimeoutError: print("silence")
except OSError: print("refused")
"#;

fn talk(kind: &str, host: &str, port: u16) -> String {
    let args = ["netns", "exec", "client", "python3", "-I", "-c", TALK, kind, host, "198.51.100.2", &port.to_string()];
    let out = Command::new("ip").args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().into()
}

fn applications(net: &mut Net, path: &Path, log: AppLog) {
    for listen in ["TCP-LISTEN:443,fork,reuseaddr", "UDP-LISTEN:53,fork,reuseaddr"] {
        net.0.push(Command::new("ip").args(["netns", "exec", "server", "socat", listen, "PIPE"]).spawn().unwrap());
    }
    std::thread::spawn(move || apps::run(&CLASSES, Box::new(move |id, f| log.add(id, f.protocol, f.host.as_deref()))));
    sleep(Duration::from_millis(500));

    let any = json!(["any"]);
    let rule = |id: &str, apps: Value, categories: Value, action: &str| {
        json!({"id": id, "name": id, "from": ["lan"], "to": ["wan"], "source": any, "destination": any, "services": any,
            "apps": apps, "categories": categories, "action": action, "log": true})
    };
    let mut c = base();
    c["url_categories"] = json!([{"id": "work", "name": "Work", "domains": ["example.com"]}]);
    c["policy"] = json!([
        rule("no_tube", json!(["youtube"]), any.clone(), "deny"),
        rule("no_games", any.clone(), json!(["games"]), "reject"),
        rule("work", json!(["ssl", "http"]), json!(["work"]), "allow"),
        rule("tube_by_http", json!(["http"]), json!(["streaming"]), "allow"),
        rule("admin", json!(["ssh"]), any.clone(), "allow"),
    ]);
    sleep(Duration::from_secs(1));
    let before = logs::search(path, &Filter::default()).unwrap()[0].id;
    load(&c, &Live::default());
    LOADED.set(None);
    let port = 443;
    for (kind, host, want) in [
        ("tls", "www.example.com", "passes"),
        ("http", "example.com", "passes"),
        ("tls", "www.youtube.com", "refused"),
        ("http", "www.youtube.com", "refused"),
        ("http", "www.netflix.com", "passes"),
        ("tls", "www.netflix.com", "refused"),
        ("tls", "store.steampowered.com", "refused"),
        ("ssh", "", "passes"),
        ("junk", "", "refused"),
    ] {
        assert_eq!(talk(kind, host, port), want, "{kind} {host}");
    }
    assert_eq!(talk("junk", "", 53), "refused", "UDP");
    let hits = system::hits().unwrap();
    let count = |n: &str| hits[&format!("rule_{n}")];
    assert_eq!((count("work"), count("no_tube"), count("no_games"), count("tube_by_http"), count("admin")), (2, 2, 1, 1, 1));
    assert_eq!(hits["default_deny"], 3);

    // The log knows what it was.
    let find = |f: &Filter| logs::search(path, f).unwrap().into_iter().filter(|s| s.id > before).collect::<Vec<_>>();
    let of_tube = Filter { host: Some("youtube.com".into()), ..Filter::default() };
    let done = (0..50).any(|_| {
        sleep(Duration::from_millis(100));
        // It is written in parts.
        find(&Filter::default()).len() >= 10 && find(&of_tube).len() == 2
    });
    let all = find(&Filter::default());
    assert!(done, "{all:?}");
    assert!(find(&of_tube).iter().all(|s| s.action == "deny" && s.from == "lan" && s.to == "wan" && s.source.to_string() == "10.1.0.2"));
    assert!(find(&Filter { app: Some("ssh".into()), ..Filter::default() }).iter().all(|s| s.action == "allow"));
    assert_eq!(all.len(), 10, "one line for each session: {all:?}");

    // A new commit counts for the next session, and open ones stay.
    c["policy"][0]["disabled"] = json!(true);
    c["policy"][3]["apps"] = json!(["ssl"]);
    load(&c, &Live::default());
    LOADED.set(None);
    assert_eq!(talk("tls", "www.youtube.com", port), "passes");
    assert_eq!(talk("http", "www.netflix.com", port), "refused");

    // Looking at everything changes nothing but the log.
    let mut c = base();
    c["app_id"] = json!({"all": true});
    c["policy"] = json!([rule("all", any.clone(), any.clone(), "allow")]);
    load(&c, &Live::default());
    LOADED.set(None);
    assert_eq!(talk("junk", "", port), "passes");
    assert_eq!(talk("junk", "", 53), "passes");
    assert!(ping("client", "198.51.100.2"));
    assert_eq!(get("client", "198.51.100.2", 80), "server 198.51.100.1", "the server speaks first and the client says nothing");
}

#[test]
#[ignore = "needs root, run tests/run.sh"]
fn packets() {
    let mut net = Net::new();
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

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs.db");
    let mut names = Some(Names::new(&serde_json::from_value(base()).unwrap()));
    let log = logs::collect(&path, Default::default(), move || names.take()).unwrap();
    sleep(Duration::from_millis(500));
    traffic_log(&path);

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

    applications(&mut net, &path, log);
}
