//! `phoenixd serve` runs the daemon. `phoenixd closed-rules` prints a ruleset
//! that blocks everything, which the system loads before the network starts.
//! `phoenixd reset-admin`, on the console, lets a locked out owner in again.

use axum_server::tls_rustls::RustlsConfig;
use phoenixd::{
    access::SUPERUSER,
    accounts::{self, Accounts, MIN_PASSWORD},
    api::{self, App},
    first_boot::Settings,
    logs::{self, Names},
    model::Config,
    nft::{self, Live},
    store::{Store, now},
    system::{self, System},
    web,
};
use std::{
    error::Error,
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

type Res<T = ()> = Result<T, Box<dyn Error>>;

const DATA: &str = "/var/lib/phoenix";
const LISTEN: ([u8; 4], u16) = ([0, 0, 0, 0], 443);
/// Account for both the web interface and the console.
const ADMIN: &str = "admin";
const SSH_KEYS: &str = "/var/lib/phoenix-ssh/admin";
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
    let mut accounts = Accounts::open(&Path::new(DATA).join("state.db"))?;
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
    let mut store = Store::open(data, System::default(), Config::empty("phoenix".parse()?))?;
    let mut accounts = Accounts::open(&data.join("state.db"))?;
    if store.state().running == 0 {
        first_boot(&mut store, &mut accounts)?;
    } else if let Err(e) = store.boot() {
        // Stay up: the rules loaded before the network still block everything,
        // and the console can be used to repair.
        eprintln!("the saved configuration could not be applied: {e}");
    }

    show_issue(data);

    let app = Arc::new(App { store: store.into(), accounts: accounts.into(), logs: data.join("logs.db") });
    let (names, mut seen) = (app.clone(), 0);
    let new_names = move || {
        // A commit holds the lock for a while. The next batch asks again.
        let store = names.store.try_lock().ok()?;
        let running = store.state().running;
        let c = (running != seen).then(|| store.running().ok())??;
        seen = running;
        Some(Names::new(&c))
    };
    // A damaged log must not stop the firewall.
    if let Err(e) = logs::collect(&app.logs, new_names) {
        eprintln!("the traffic log is off: {e}");
    }
    let timer = app.clone();
    std::thread::spawn(move || {
        let mut last = None;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let mut store = timer.store.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = store.tick(now()) {
                eprintln!("undoing the unconfirmed commit failed, trying again: {e}");
            }
            // Say it once, not every second.
            let error = store.refresh(now()).err().map(|e| e.to_string());
            if error != last
                && let Some(e) = &error
            {
                eprintln!("following DHCP leases failed, trying again: {e}");
            }
            last = error;
        }
    });

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls = tls(&data.join("tls-cert.pem"), &data.join("tls-key.pem")).await?;
    println!("listening on port {}", LISTEN.1);
    let web = std::env::var("PHOENIX_WEB").map_err(|_| "PHOENIX_WEB must name the directory of the web interface")?;
    let router = api::router(app).merge(web::router(Path::new(&web))?);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    axum_server::bind_rustls(LISTEN.into(), tls).serve(service).await?;
    Ok(())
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

fn first_boot(store: &mut Store<System>, accounts: &mut Accounts) -> Res {
    let ovf = Command::new("vmware-rpctool").arg("info-get guestinfo.ovfEnv").stderr(Stdio::null()).output();
    let xml = ovf.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let settings = match xml.as_deref().map(Settings::from_ovf) {
        Some(Ok(s)) => s,
        Some(Err(e)) => {
            eprintln!("the VM properties are not readable: {e}");
            Settings::default()
        }
        None => Settings::default(),
    };

    let given = settings.password.clone().filter(|p| p.chars().count() >= MIN_PASSWORD && !p.contains(['\n', '\r']));
    let password = given.clone().unwrap_or_else(accounts::random_text);
    accounts.set(ADMIN, SUPERUSER, Some(&password))?;
    if let Err(e) = console_account(&password, settings.ssh_key.as_deref()) {
        eprintln!("console account: {e}");
    }

    let adapters = system::adapters()?;
    let config = settings.config(&adapters).or_else(|e| {
        eprintln!("the VM properties cannot be used, trying DHCP: {e}");
        Settings { mac: settings.mac.clone(), ..Settings::default() }.config(&adapters)
    })?;
    let nic = config.interfaces[0].name.clone();
    store.set_candidate(&config)?;
    store.commit("system", "First boot", now(), None)?;

    // The console replaces \4{nic} with the current address.
    let mut issue = format!("\nPhoenix FW\nManagement: https://\\4{{{nic}}}/\n");
    if given.is_none() {
        issue += &format!("First login: {ADMIN} / {password}  (change this password)\n");
    }
    private_file(&Path::new(DATA).join("issue"), &(issue + "\n"))
}

/// Sets the console password and SSH key of the administrator.
fn console_account(password: &str, ssh_key: Option<&str>) -> Res {
    let mut p = Command::new("chpasswd").stdin(Stdio::piped()).spawn()?;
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
