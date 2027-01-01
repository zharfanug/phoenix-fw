//! `phoenixd serve` runs the daemon. `phoenixd closed-rules` prints a ruleset
//! that blocks everything, which the system loads before the network starts.
//! `phoenixd reset-admin`, on the console, lets a locked out owner in again.

use axum_server::tls_rustls::RustlsConfig;
use phoenixd::{
    access::SUPERUSER,
    accounts::{self, Accounts, MIN_PASSWORD},
    api::{self, App},
    apps, devices,
    first_boot::{Password, Settings},
    guard,
    health::{self, Alerts, Reading},
    ids, lists,
    logs::{self, Names},
    mail::Mailer,
    model::Config,
    nft::{self, Live},
    pair::{self, Memory},
    proxy, release, requests,
    store::{Apply, Store, now},
    syslog::{Forwarder, Severity},
    system::{self, System},
    usage, web,
};
use std::{
    collections::BTreeSet,
    error::Error,
    fmt::Display,
    fs,
    io::Write,
    net::{SocketAddr, TcpListener},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

type Res<T = ()> = Result<T, Box<dyn Error>>;

const DATA: &str = "/var/lib/phoenix";
const LISTEN: ([u8; 4], u16) = ([0, 0, 0, 0], 443);
/// Account for both the web interface and the console.
const ADMIN: &str = "admin";
const SSH_KEYS: &str = "/var/lib/phoenix-ssh/admin";
/// Drive with the settings of a VM on Proxmox.
const CLOUD_INIT: &str = "/dev/disk/by-label/cidata";
/// Text above the console login, read by agetty.
const ISSUE: &str = "/run/issue.d/phoenix.issue";

fn main() -> Res {
    match std::env::args().nth(1).as_deref() {
        Some("closed-rules") => {
            print!("{}", nft::render(&Config::empty("phoenix".parse()?), &Live::default()));
            Ok(())
        }
        Some("serve") => serve(),
        Some("reset-admin") => reset_admin(),
        _ => Err("usage: phoenixd serve | closed-rules | reset-admin".into()),
    }
}

/// Gives the first administrator a new password and turns the codes off.
fn reset_admin() -> Res {
    let mut accounts = Accounts::open(&Path::new(DATA).join("state.db"), Arc::default())?;
    let password = accounts::random_text();
    accounts.audit("console", "", "reset administrator", ADMIN)?;
    accounts.set(ADMIN, SUPERUSER, Some(&password))?;
    if accounts.has_mfa(ADMIN)? {
        accounts.delete_mfa(ADMIN)?;
    }
    println!("{ADMIN} / {password}");
    Ok(())
}

#[tokio::main]
async fn serve() -> Res {
    let data = Path::new(DATA);
    fs::create_dir_all(data)?;
    let syslog = Arc::new(Forwarder::default());
    let mut accounts = Accounts::open(&data.join("state.db"), syslog.clone())?;
    let mut store = Store::open(data, System::default(), Config::empty("phoenix".parse()?))?;
    store.system().set_node(accounts.node()?);
    store.system().set_secrets(accounts.secrets()?);
    set_blocked(&mut store, &accounts);
    let before = store.state().running;
    let mut works = true;
    if before == 0 {
        first_boot(&mut store, &mut accounts)?;
    } else {
        let result = store.boot();
        if let Ok(c) = store.running() {
            syslog.configure(&c.local(accounts.node()?));
        }
        report_undo(&mut accounts, before, store.state().running);
        if let Some(n) = store.unreadable() {
            accounts.event(Severity::Warning, "version skipped", &format!("this release cannot read version {n}, using {before}"))?;
        }
        if let Err(e) = result {
            // Stay up: the rules loaded before the network still block
            // everything, and the console can be used to repair.
            eprintln!("the saved configuration could not be applied: {e}");
            works = false;
        }
    }

    show_issue(data);

    let app = Arc::new(App {
        store: store.into(),
        accounts: accounts.into(),
        data: data.into(),
        syslog,
        mailer: Mailer::default(),
        lists: Mutex::default(),
        rules: Mutex::default(),
        alerts: Alerts::default().into(),
        pair: Mutex::default(),
    });
    let mut config = new_config(&app);
    let new_names = move || config().map(|c| Names::new(&c));
    // A damaged log must not stop the firewall.
    let log = logs::collect(&app.logs(), app.syslog.clone(), new_names).inspect_err(|e| eprintln!("the traffic log is off: {e}")).ok();
    if let Err(e) = requests::collect(&app.requests(), app.syslog.clone(), new_config(&app)) {
        eprintln!("the request log is off: {e}");
    }
    let accounts = app.clone();
    let block = move |b: &guard::Block| ids::block(&accounts.accounts, b);
    if let Err(e) = ids::collect(&app.threats(), app.syslog.clone(), new_config(&app), block) {
        eprintln!("the log of threats is off: {e}");
    }
    let classes = lock(&app.store).system().classes();
    std::thread::spawn(move || {
        apps::run(
            &classes,
            Box::new(move |id, found| {
                if let Some(log) = &log {
                    let service = found.host.as_deref().and_then(|h| apps::CATALOG.service(h));
                    log.add(id, service.map_or(found.protocol, |s| s.id), found.host.as_deref());
                }
            }),
        )
    });
    let timer = app.clone();
    std::thread::spawn(move || watch(&timer));
    let timer = app.clone();
    std::thread::spawn(move || follow_pair(&timer));
    let timer = app.clone();
    std::thread::spawn(move || follow_vpn(&timer));
    let timer = app.clone();
    std::thread::spawn(move || follow_attackers(&timer));
    let timer = app.clone();
    std::thread::spawn(move || follow_lists(&timer));
    let timer = app.clone();
    std::thread::spawn(move || {
        if let Err(e) = follow_usage(&timer) {
            eprintln!("the use of rules is not recorded: {e}");
        }
    });

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls = tls(&data.join("tls-cert.pem"), &data.join("tls-key.pem")).await?;
    println!("listening on port {}", LISTEN.1);
    let web = std::env::var("PHOENIX_WEB").map_err(|_| "PHOENIX_WEB must name the directory of the web interface")?;
    let portal = api::portal_router(app.clone()).merge(web::router(Path::new(&web), "/portal.html")?);
    let listener = TcpListener::bind(SocketAddr::from((LISTEN.0, devices::PORT)))?;
    listener.set_nonblocking(true)?;
    let portal = axum_server::from_tcp_rustls(listener, tls.clone())?.serve(portal.into_make_service_with_connect_info::<SocketAddr>());
    tokio::spawn(async move {
        if let Err(e) = portal.await {
            eprintln!("the VPN portal stopped: {e}");
        }
    });
    let guard = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], guard::ASK)))?;
    guard.set_nonblocking(true)?;
    let guard = axum_server::from_tcp(guard)?.serve(guard::router().into_make_service());
    tokio::spawn(async move {
        if let Err(e) = guard.await {
            eprintln!("web application firewall: {e}");
        }
    });
    tokio::spawn(check_owners(app.clone()));
    let router = api::router(app.clone()).merge(web::router(Path::new(&web), "/index.html")?);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    let listener = TcpListener::bind(SocketAddr::from(LISTEN))?;
    listener.set_nonblocking(true)?;
    if works {
        std::thread::spawn(move || {
            if let Some((severity, action, detail)) = release::ready(&app.data)
                && let Err(e) = lock(&app.accounts).event(severity, action, &detail)
            {
                eprintln!("{action}: {detail}, not recorded: {e}");
            }
        });
    }
    axum_server::from_tcp_rustls(listener, tls)?.serve(service).await?;
    Ok(())
}

/// Returns the running configuration each time it has changed.
fn new_config(app: &Arc<App<System>>) -> impl FnMut() -> Option<Config> + Send + 'static {
    let (app, mut seen) = (app.clone(), 0);
    move || {
        // A commit holds the lock for a while. The next call asks again.
        let store = app.store.try_lock().ok()?;
        let changes = store.changes();
        let c = (changes != seen).then(|| store.running().ok())??;
        seen = changes;
        Some(c)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the firewall does by itself, every second.
fn watch(app: &App<System>) {
    let mut last: Option<String> = None;
    let mut config = (0, 0, Config::empty("phoenix".parse().expect("a valid name")));
    let mut active = None;
    for second in 1..=u64::MAX {
        std::thread::sleep(Duration::from_secs(1));
        let mut store = lock(&app.store);
        // The other firewall of a pair may have sent its key.
        match lock(&app.accounts).secrets() {
            Ok(s) => store.system().set_secrets(s),
            Err(e) => eprintln!("the secrets of services cannot be read: {e}"),
        }
        set_blocked(&mut store, &lock(&app.accounts));
        let before = store.state().running;
        let undo = store.tick(now()).err().map(|e| format!("undoing the unconfirmed commit failed: {e}"));
        let follow = store.refresh(now()).err().map(|e| format!("following changes failed: {e}"));
        let running = store.state().running;
        let is_active = store.system().active();
        let node = lock(&app.accounts).node().unwrap_or(config.1);
        let changes = store.changes();
        if (changes, node) != (config.0, config.1)
            && let Ok(c) = store.running()
        {
            let c = c.local(node);
            app.syslog.configure(&c);
            config = (changes, node, c);
        }
        drop(store);
        if config.2.ha.link.is_some() && active.replace(is_active) != Some(is_active) {
            let what = if is_active { "became active" } else { "became standby" };
            if let Err(e) = lock(&app.accounts).event(Severity::Notice, what, "") {
                eprintln!("{what}, not recorded: {e}");
            }
        }
        report_undo(&mut lock(&app.accounts), before, running);

        // Say it once, not every second.
        let error = undo.or(follow);
        if error != last
            && let Some(e) = &error
        {
            eprintln!("{e}, trying again");
        }
        last = error;
        if second % health::INTERVAL == 0 {
            look(app, &config.2, is_active, last.as_deref());
        }
    }
}

/// Keeps the other firewall of a pair the same as this one.
fn follow_pair(app: &App<System>) {
    let mut memory = Memory::new(Config::empty("phoenix".parse().expect("a valid name")));
    let mut last = None;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let error = pair::step(app, &mut memory).err();
        if error != last
            && let Some(e) = &error
        {
            eprintln!("comparing with the other firewall failed: {e}, trying again");
        }
        last = error;
    }
}

/// Remembers when rules were used and changed. Returns only if the record
/// cannot be opened.
fn follow_usage(app: &App<System>) -> Result<(), String> {
    let mut record = usage::Record::open(&app.usage()).map_err(|e| e.to_string())?;
    let mut last = None;
    loop {
        let error = look_at_rules(app, &mut record).err();
        if error != last
            && let Some(e) = &error
        {
            eprintln!("the use of rules was not recorded: {e}, trying again");
        }
        last = error;
        std::thread::sleep(Duration::from_secs(usage::INTERVAL));
    }
}

fn look_at_rules(app: &App<System>, record: &mut usage::Record) -> Result<(), String> {
    let known = record.version().map_err(|e| e.to_string())?;
    let running = lock(&app.store).state().running;
    if running != known {
        // The first time, older versions tell when each rule was made.
        let first = if known == 0 { 1 } else { running };
        for n in first..=running {
            let version = lock(&app.store).version(n);
            match version {
                Ok(v) => record.learn(&v.config, &v.meta, now()).map_err(|e| e.to_string())?,
                Err(e) if n == running => return Err(e.to_string()),
                // Gone, or written by a release that knew something else.
                Err(_) => {}
            }
        }
    }
    record.count(&system::hits()?, now()).map_err(|e| e.to_string())
}

/// Blocks the devices of people who have left the directory.
async fn check_owners(app: Arc<App<System>>) {
    let mut wait = 20;
    loop {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        wait = 300;
        let now = {
            let Ok(c) = lock(&app.store).running() else { continue };
            // Changes on the standby firewall would be lost.
            if lock(&app.pair).status.changes_belong_to().is_some() {
                continue;
            }
            let a = lock(&app.accounts);
            let (Ok(all), Ok(secret)) = (a.devices(), a.password_of(accounts::Service::Ldap)) else { continue };
            let owners: BTreeSet<_> = all.into_iter().map(|d| d.owner).filter(|o| o.starts_with("ldap:")).collect();
            (c, secret, owners)
        };
        let (c, secret, owners) = now;
        for owner in owners {
            let Some(allowed) = devices::may_connect(&c, &secret, &owner).await else { continue };
            let mut a = lock(&app.accounts);
            let what = if allowed { "VPN devices allowed again" } else { "VPN devices blocked" };
            let result =
                a.block_devices(&owner, !allowed).and_then(|new| if new { a.event(Severity::Notice, what, &owner) } else { Ok(()) });
            if let Err(e) = result {
                eprintln!("{what}: {owner}: {e}");
            }
        }
    }
}

fn set_blocked(store: &mut Store<System>, accounts: &Accounts) {
    match accounts.blocks(now()) {
        Ok(all) => store.system().set_blocked(all.iter().filter_map(|b| guard::range(&b.address)).collect()),
        Err(e) => eprintln!("the blocked addresses cannot be read: {e}"),
    }
}

/// Finds new attackers.
fn follow_attackers(app: &App<System>) {
    let mut failures = 0;
    loop {
        std::thread::sleep(Duration::from_secs(5));
        let c = {
            let mut store = lock(&app.store);
            let Ok(c) = store.running() else { continue };
            if !store.system().active() {
                continue;
            }
            c
        };
        match guard::follow(&c, &app.accounts) {
            Ok(()) => failures = 0,
            Err(e) => {
                failures += 1;
                // CrowdSec needs some seconds to start.
                if failures == 12 {
                    eprintln!("looking for attackers failed: {e}, trying again");
                }
            }
        }
    }
}

/// Fetches address lists and detection rules from the web.
fn follow_lists(app: &App<System>) {
    let dir = Path::new(lists::DIR);
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let c = {
            let mut store = lock(&app.store);
            let Ok(c) = store.running() else { continue };
            // The other firewall of a pair sends them.
            if !store.system().active() {
                continue;
            }
            c
        };
        lists::clean(&c, dir);
        let due = ids::is_due(&c, &lock(&app.rules), now());
        if due {
            let result = ids::fetch(&c);
            *lock(&app.rules) = result;
        }
        let due = lists::due(&c, dir, &mut lock(&app.lists), now());
        if let Some((id, url)) = due {
            let result = lists::fetch(dir, &id, &url);
            lock(&app.lists).insert(id, result);
        }
    }
}

/// Keeps the way to peers with a changing address.
fn follow_vpn(app: &App<System>) {
    let mut last = None;
    loop {
        std::thread::sleep(Duration::from_secs(10));
        let Ok(c) = lock(&app.store).running() else { continue };
        let error = system::follow_vpn_names(&c).err();
        if error != last
            && let Some(e) = &error
        {
            eprintln!("looking for WireGuard peers failed: {e}, trying again");
        }
        last = error;
    }
}

/// Finds out what is wrong and records what changed.
fn look(app: &App<System>, c: &Config, active: bool, error: Option<&str>) {
    let adapters = system::adapters().unwrap_or_default();
    let stopped = system::stopped(c, active).unwrap_or_default();
    let mut troubles = health::troubles(c, active, &Reading::take(c, &app.data), &adapters, &stopped, &app.syslog.status());
    troubles.extend(lock(&app.pair).status.troubles());
    troubles.extend(proxy::troubles(c, active, &proxy::acme_store(), now()));
    // Without the details, which may change each time.
    troubles.extend(error.and_then(|e| Some(e.split_once(':')?.0.to_string())));
    if active {
        troubles.extend(ids::trouble(c, &lock(&app.rules), now()));
        troubles.extend(lists::troubles(c, lists::DIR.as_ref(), &lock(&app.lists), now()));
    }
    if app.mailer.error().is_some() {
        troubles.insert("alerts cannot be sent by email".into());
    }
    let (raised, over) = lock(&app.alerts).update(now(), &troubles);
    let mut accounts = lock(&app.accounts);
    if let Ok(password) = accounts.password_of(accounts::Service::Email) {
        app.mailer.configure(c, &password);
    }
    app.mailer.send(now(), raised.iter().cloned().chain(over.iter().map(|t| format!("over: {t}"))));
    let raised = raised.iter().map(|t| (Severity::Warning, "alert", t));
    for (severity, action, text) in raised.chain(over.iter().map(|t| (Severity::Notice, "alert over", t))) {
        if let Err(e) = accounts.event(severity, action, text) {
            eprintln!("{action}: {text}, not recorded: {e}");
        }
    }
}

fn report_undo(accounts: &mut Accounts, before: u32, after: u32) {
    if before != after
        && let Err(e) = accounts.event(Severity::Warning, "commit undone", &format!("version {before} was not confirmed, back to {after}"))
    {
        eprintln!("the undone commit was not recorded: {e}");
    }
}

/// Shows the management address on the console. Failing is harmless.
fn show_issue(data: &Path) {
    if let Ok(text) = fs::read_to_string(data.join("issue")) {
        let _ = fs::create_dir_all("/run/issue.d").and_then(|()| fs::write(ISSUE, text));
        let _ = Command::new("agetty").arg("--reload").status();
    }
}

/// Loads the management certificate, or creates a self-signed one.
async fn tls(cert: &Path, key: &Path) -> Res<RustlsConfig> {
    if !cert.exists() {
        let c = rcgen::generate_simple_self_signed(vec!["phoenix".into()])?;
        // The certificate goes last: it marks the pair as complete.
        private_file(key, &c.signing_key.serialize_pem())?;
        private_file(cert, &c.cert.pem())?;
    }
    Ok(RustlsConfig::from_pem_file(cert, key).await?)
}

fn private_file(path: &Path, content: &str) -> Res {
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(content.as_bytes())?;
    Ok(f.sync_all()?)
}

/// The properties that vSphere hands to the VM.
fn vsphere_settings() -> Option<Settings> {
    let ovf = Command::new("vmware-rpctool").arg("info-get guestinfo.ovfEnv").stderr(Stdio::null()).output();
    let out = ovf.ok().filter(|o| o.status.success())?;
    readable("VM properties", Settings::from_ovf(&String::from_utf8_lossy(&out.stdout)))
}

/// The cloud-init drive that Proxmox attaches.
fn proxmox_settings() -> Option<Settings> {
    if !Path::new(CLOUD_INIT).exists() {
        return None;
    }
    let dir = Path::new("/run/phoenix/cloud-init");
    let read = || -> Res<Settings> {
        fs::create_dir_all(dir)?;
        if !Command::new("mount").args(["-o", "ro,nodev,nosuid,noexec", CLOUD_INIT]).arg(dir).status()?.success() {
            return Err("mount failed".into());
        }
        let text = |name: &str| fs::read_to_string(dir.join(name));
        let (user, network) = (text("user-data"), text("network-config"));
        let _ = Command::new("umount").arg(dir).status();
        Ok(Settings::from_cloud_init(&user?, &network.unwrap_or_default())?)
    };
    readable("cloud-init drive", read())
}

fn readable<E: Display>(what: &str, s: Result<Settings, E>) -> Option<Settings> {
    s.map_err(|e| eprintln!("the {what} cannot be read: {e}")).ok()
}

fn first_boot(store: &mut Store<System>, accounts: &mut Accounts) -> Res {
    let settings = vsphere_settings().or_else(proxmox_settings).unwrap_or_default();

    let given = settings.password.clone().filter(|p| match p {
        Password::Plain(p) => p.chars().count() >= MIN_PASSWORD && !p.contains(['\n', '\r']),
        Password::Hashed(p) => !p.contains(['\n', '\r', ':']),
    });
    let mut first_login = String::new();
    let password = given.unwrap_or_else(|| {
        let p = accounts::random_text();
        first_login = format!("First login: {ADMIN} / {p}  (change this password)\n");
        Password::Plain(p)
    });
    match &password {
        Password::Plain(p) => accounts.set(ADMIN, SUPERUSER, Some(p))?,
        Password::Hashed(p) => accounts.set_hashed(ADMIN, SUPERUSER, p)?,
    }
    if let Err(e) = console_account(&password, settings.ssh_key.as_deref()) {
        eprintln!("console account: {e}");
    }

    let adapters = system::adapters()?;
    let config = settings.config(&adapters).or_else(|e| {
        eprintln!("the settings of the VM cannot be used, trying DHCP: {e}");
        Settings { mac: settings.mac.clone(), ..Settings::default() }.config(&adapters)
    })?;
    let nic = config.interfaces[0].name.clone();
    store.set_candidate(&config)?;
    store.commit("system", "First boot", now(), None)?;

    // The console replaces \4{nic} with the current address.
    private_file(&Path::new(DATA).join("issue"), &format!("\nPhoenix FW\nManagement: https://\\4{{{nic}}}/\n{first_login}\n"))
}

/// Sets the console password and SSH key of the administrator.
fn console_account(password: &Password, ssh_key: Option<&str>) -> Res {
    let (args, password): (&[&str], _) = match password {
        Password::Plain(p) => (&[], p),
        Password::Hashed(p) => (&["--encrypted"], p),
    };
    let mut p = Command::new("chpasswd").args(args).stdin(Stdio::piped()).spawn()?;
    p.stdin.take().ok_or("no input")?.write_all(format!("{ADMIN}:{password}\n").as_bytes())?;
    if !p.wait()?.success() {
        return Err("chpasswd failed".into());
    }
    if let Some(k) = ssh_key {
        // sshd reads this as the user who logs in, so it cannot be private.
        fs::write(SSH_KEYS, format!("{k}\n"))?;
        fs::set_permissions(SSH_KEYS, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}
