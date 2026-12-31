//! Two firewalls on two addresses of this machine: joining, and copying what
//! is newer. Needs root for the port, so it only runs through tests/run.sh.

use axum_server::tls_rustls::RustlsConfig;
use phoenixd::{
    accounts::Accounts,
    api::{self, App},
    ha,
    model::Config,
    pair::{self, Memory},
    store::{Apply, Store, now},
};
use serde_json::json;
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};

const PW: &str = "correct horse battery";

struct Fake(Arc<AtomicBool>);

impl Apply for Fake {
    fn check(&mut self, _: &Config) -> Result<(), String> {
        Ok(())
    }
    fn apply(&mut self, c: &Config) -> Result<(), String> {
        if c.ntp.is_empty() { Ok(()) } else { Err("no clock here".into()) }
    }
    fn active(&self) -> bool {
        self.0.load(SeqCst)
    }
}

struct Firewall {
    app: Arc<App<Fake>>,
    active: Arc<AtomicBool>,
    memory: Memory,
    _dir: tempfile::TempDir,
}

fn empty() -> Config {
    Config::empty("phoenix".parse().unwrap())
}

impl Firewall {
    async fn start(address: &str, config: Config, admin: &str) -> Firewall {
        let dir = tempfile::tempdir().unwrap();
        let c = rcgen::generate_simple_self_signed(vec!["phoenix".into()]).unwrap();
        let (cert, key) = (dir.path().join("tls-cert.pem"), dir.path().join("key.pem"));
        fs::write(&cert, c.cert.pem()).unwrap();
        fs::write(&key, c.signing_key.serialize_pem()).unwrap();

        let active = Arc::new(AtomicBool::new(true));
        let mut store = Store::open(dir.path(), Fake(active.clone()), empty()).unwrap();
        store.set_candidate(&config).unwrap();
        store.commit("root", "", now(), None).unwrap();
        let mut accounts = Accounts::open(&dir.path().join("state.db"), Arc::default()).unwrap();
        accounts.set(admin, "superuser", Some(PW)).unwrap();
        let app = Arc::new(App {
            store: store.into(),
            accounts: accounts.into(),
            data: dir.path().into(),
            syslog: Arc::default(),
            mailer: Default::default(),
            lists: Default::default(),
            rules: Default::default(),
            alerts: Mutex::default(),
            pair: Mutex::default(),
        });
        let listener = TcpListener::bind((address, 443)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let tls = RustlsConfig::from_pem_file(cert, key).await.unwrap();
        let service = api::router(app.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(axum_server::from_tcp_rustls(listener, tls).unwrap().serve(service));
        Firewall { app, active, memory: Memory::new(empty()), _dir: dir }
    }

    /// Runs something that waits for the network, or for the disk.
    fn step(&mut self) {
        tokio::task::block_in_place(|| pair::step(&self.app, &mut self.memory)).unwrap();
    }
    fn commit(&self, change: impl FnOnce(&mut Config)) -> u32 {
        let mut s = self.app.store.lock().unwrap();
        let mut c = s.running().unwrap();
        change(&mut c);
        s.set_candidate(&c).unwrap();
        s.commit("root", "", now(), None).unwrap()
    }
    fn running(&self) -> (u32, Config) {
        let s = self.app.store.lock().unwrap();
        (s.state().running, s.running().unwrap())
    }
    fn admins(&self) -> Vec<String> {
        self.app.accounts.lock().unwrap().list().unwrap().into_iter().map(|a| a.name).collect()
    }
    fn status(&self) -> pair::Status {
        self.app.pair.lock().unwrap().status.clone()
    }
    fn hold(&self) -> bool {
        ha::is_set(Path::new(ha::DIR), ha::HOLD)
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, run tests/run.sh"]
async fn two_firewalls() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    ha::prepare(Path::new(ha::DIR)).unwrap();
    let ip = |args: &str| assert!(Command::new("ip").args(args.split(' ')).status().unwrap().success(), "{args}");
    for a in ["169.254.7.1/32", "169.254.7.2/32", "10.77.0.1/32", "10.77.0.2/32"] {
        ip(&format!("addr add {a} dev lo"));
    }
    let config: Config = serde_json::from_value(json!({
        "hostname": "fw1",
        "ha": {"link": "ha0", "second_hostname": "fw2"},
        "interfaces": [
            {"name": "mgmt0", "mode": "static", "address": "10.77.0.1/24", "second_address": "10.77.0.2/24"},
            {"name": "ha0", "mode": "static", "address": "169.254.7.1/30", "second_address": "169.254.7.2/30"}
        ]
    }))
    .unwrap();
    // Listening everywhere would hide which address was asked.
    let mut one = Firewall::start("169.254.7.1", config.clone(), "root").await;
    let mut two = Firewall::start("169.254.7.2", empty(), "other").await;
    two.active.store(false, SeqCst);
    one.commit(|c| c.require_codes = false);
    // Both have a version 2, with different content.
    two.commit(|_| {});
    two.step();
    assert!(!two.status().configured);

    let to: SocketAddr = "169.254.7.1:443".parse().unwrap();
    let join = |code: &str| tokio::task::block_in_place(|| pair::join(&two.app, to, code));
    assert!(pair::new_code(&two.app).unwrap_err().contains("first"), "nothing to join");
    let code = pair::new_code(&one.app).unwrap();
    let (secret, pin) = code.split_once('-').unwrap();
    assert!(join("x").unwrap_err().contains("complete code"));
    assert!(join(&format!("{}-{pin}", "a".repeat(32))).unwrap_err().contains("wrong"));
    let other = if pin.starts_with('0') { "1" } else { "0" };
    let e = join(&format!("{secret}-{other}{}", &pin[1..])).unwrap_err();
    assert!(e.contains("certificate"), "someone in between: {e}");
    assert_eq!(two.admins(), ["other"]);
    join(&code).unwrap();
    assert!(join(&code).unwrap_err().contains("wrong"), "works once");
    assert_eq!((two.running(), two.admins()), (one.running(), vec!["root".to_string()]));

    one.step();
    two.step();
    let (s1, s2) = (one.status(), two.status());
    assert_eq!((s1.report.hostname.as_str(), s2.report.hostname.as_str(), s2.report.node), ("fw1", "fw2", 2));
    assert_eq!((s1.changes_belong_to(), s2.changes_belong_to()), (None, Some("fw1")));
    assert!(s1.peer.unwrap().on_link && !one.hold());

    // Changes arrive, in both directions.
    let n = one.commit(|c| c.hostname = "gate1".parse().unwrap());
    one.app.accounts.lock().unwrap().set("eve", "readonly", Some(PW)).unwrap();
    two.step();
    assert_eq!((two.running().0, two.running(), two.admins()), (n, one.running(), one.admins()));
    two.commit(|c| c.hostname = "gate2".parse().unwrap());
    one.step();
    assert_eq!(one.running(), two.running());

    // One that does not work there is reported and leaves the old one.
    let good = two.running();
    {
        let mut s = one.app.store.lock().unwrap();
        let mut v = s.version(good.0).unwrap();
        v.meta.number += 1;
        v.config.zones = serde_json::from_value(json!([{"id": "a", "name": "A"}])).unwrap();
        s.adopt(&v, None).unwrap();
    }
    let file = one.app.data.join(format!("versions/{}.json", good.0 + 1));
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&file, text.replace("\"hostname\"", "\"from_the_future\": 1, \"hostname\"")).unwrap();
    fs::write(&file, text.replace("\"ntp\": []", "\"ntp\": [\"time.example.com\"]")).unwrap();
    two.step();
    assert_eq!(two.running(), good);
    assert!(two.status().error.unwrap().contains("no clock here"));
    assert!(two.status().troubles().iter().any(|t| t.contains("cannot be used")));
    fs::write(&file, text).unwrap();
    one.commit(|_| {});
    two.step();
    assert_eq!((two.running(), two.status().error), (one.running(), None));

    // Strangers get nothing.
    let post = |key: &str| {
        let key = format!("Authorization: Bearer {key}");
        let args = ["-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", &key, "-H", "Content-Type: application/json", "-d", "{}"];
        let out = Command::new("curl").args(args).arg("https://169.254.7.1/api/v1/ha/sync").output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!((post("").as_str(), post("guess").as_str()), ("401", "401"));
    let key = one.app.accounts.lock().unwrap().pair().unwrap().unwrap().key;
    assert_eq!(post(&key), "422", "the right key, but no report");

    // Without the link, the way around it keeps the standby one back.
    let around = {
        let l = TcpListener::bind("10.77.0.1:443").unwrap();
        l.set_nonblocking(true).unwrap();
        let tls = RustlsConfig::from_pem_file(one.app.data.join("tls-cert.pem"), one.app.data.join("key.pem")).await.unwrap();
        let service = api::router(one.app.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(axum_server::from_tcp_rustls(l, tls).unwrap().serve(service))
    };
    ip("addr del 169.254.7.1/32 dev lo");
    two.step();
    let p = two.status().peer.unwrap();
    assert!(!p.on_link && two.hold(), "{p:?}, hold {}", two.hold());
    ip("addr add 169.254.7.1/32 dev lo");
    two.step();
    assert!(two.status().peer.unwrap().on_link && !two.hold());
    around.abort();
}
