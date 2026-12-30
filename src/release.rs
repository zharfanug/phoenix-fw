//! Installed releases of the whole system, and upgrades.
//!
//! An upgrade is a signed file. It becomes a new NixOS generation next to the
//! old ones and runs after a restart. The boot loader tries it once: a release
//! that does not get as far as [`READY`] is skipped at the next start.

use crate::syslog::Severity;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const PROFILE: &str = "/nix/var/nix/profiles/system";
const BOOTED: &str = "/run/booted-system";
/// Older releases to keep besides the one that runs.
const KEEP: usize = 2;
/// First line of an upgrade file. Then follow the manifest as JSON, its
/// signature in hexadecimal, and the packed system.
const MAGIC: &str = "phoenix-upgrade 1\n";
/// Tells the system that this release works. A unit waits for it.
const READY: &str = "/run/phoenix/ready";
/// Largest head of a file, before the signature was checked.
const MAX_HEAD: u64 = 4096;
pub const MAX_BYTES: u64 = 8 << 30;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    /// Path of the system in the Nix store.
    system: String,
    size: u64,
    sha256: String,
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().as_bytes();
    s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok().filter(|c| c.len() == 2)?, 16).ok()).collect()
}

/// Reads an upgrade file and keeps the packed system in `to`. Nothing is
/// written before the signature was checked. `keys` has one public key per line.
pub fn receive(from: impl Read, keys: &str, to: &Path) -> Result<Manifest, String> {
    let io = |e: io::Error| format!("the upload failed: {e}");
    let mut from = BufReader::new(from);
    let mut head = (&mut from).take(MAX_HEAD);
    let mut line = || {
        let mut s = Vec::new();
        head.read_until(b'\n', &mut s).map_err(io)?;
        String::from_utf8(s).map_err(|_| "this is not an upgrade file".to_string())
    };
    if line()? != MAGIC {
        return Err("this is not an upgrade file".into());
    }
    let (manifest, signature) = (line()?, line()?);
    let signed = format!("{MAGIC}{manifest}");
    let good = |key: Vec<u8>, sig: &[u8]| UnparsedPublicKey::new(&ED25519, key).verify(signed.as_bytes(), sig).is_ok();
    if !from_hex(&signature).is_some_and(|sig| keys.lines().filter_map(from_hex).any(|k| good(k, &sig))) {
        return Err("the signature is not valid".into());
    }
    let m: Manifest = serde_json::from_str(&manifest).map_err(|e| format!("the manifest is not readable: {e}"))?;

    let mut out = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(to).map_err(io)?;
    let (mut hash, mut size, mut buffer) = (Sha256::new(), 0, vec![0; 1 << 20]);
    loop {
        let n = from.read(&mut buffer).map_err(io)?;
        size += n as u64;
        if n == 0 || size > m.size {
            break;
        }
        hash.update(&buffer[..n]);
        out.write_all(&buffer[..n]).map_err(io)?;
    }
    if size != m.size || from_hex(&m.sha256).as_deref() != Some(&hash.finalize()[..]) {
        return Err("the file is damaged or incomplete".into());
    }
    Ok(m)
}

#[derive(Debug, Serialize)]
pub struct Release {
    pub number: u32,
    pub version: String,
    /// Seconds since 1970.
    pub installed: u64,
    pub running: bool,
    /// Runs after the next restart.
    pub next: bool,
}

fn link(number: u32) -> PathBuf {
    format!("{PROFILE}-{number}-link").into()
}

/// All installed releases, newest first.
pub fn list() -> Vec<Release> {
    let dir = Path::new(PROFILE).parent().and_then(|d| fs::read_dir(d).ok());
    let booted = fs::canonicalize(BOOTED).ok();
    let next = fs::read_link(PROFILE).ok();
    let mut out: Vec<_> = dir
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let number = e.file_name().to_str()?.strip_prefix("system-")?.strip_suffix("-link")?.parse().ok()?;
            let time = fs::symlink_metadata(e.path()).ok()?.modified().ok()?;
            Some(Release {
                number,
                version: version(&e.path()),
                installed: time.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
                running: fs::canonicalize(e.path()).ok() == booted,
                next: next.as_deref() == Some(Path::new(&e.file_name())),
            })
        })
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.number));
    out
}

fn find(system: &str) -> Option<u32> {
    let is = |r: &Release| fs::canonicalize(link(r.number)).is_ok_and(|p| p == Path::new(system));
    list().iter().find(|r| is(r)).map(|r| r.number)
}

fn version(system: &Path) -> String {
    fs::read_to_string(system.join("etc/phoenix/version")).map_or("unknown".into(), |s| s.trim().into())
}

/// The version that runs, empty outside the appliance.
pub fn running() -> String {
    if Path::new(BOOTED).exists() { version(BOOTED.as_ref()) } else { String::new() }
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let out = cmd.output().map_err(|e| format!("{name}: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("{name}: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}

/// What is to run after the next restart. While this file exists, the system
/// restarts by itself when a release on trial does not work.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Plan {
    version: String,
    system: String,
    /// The start of the machine during which this was planned.
    boot: String,
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().into()
}

fn plan_file(data: &Path) -> PathBuf {
    data.join("upgrade.json")
}

/// Installs a received file. It runs after the next restart.
pub fn install(m: &Manifest, file: &Path, data: &Path) -> Result<(), String> {
    if find(&m.system).is_some() {
        return Err(format!("version {} is already installed", m.version));
    }
    make_room()?;
    let mut unpack = Command::new("zstd").arg("-dcq").arg(file).stdout(Stdio::piped()).spawn().map_err(|e| format!("zstd: {e}"))?;
    let packed = unpack.stdout.take().ok_or("zstd has no output")?;
    let result = run(Command::new("nix-store").arg("--import").stdin(packed));
    let unpacked = unpack.wait().map_err(|e| format!("zstd: {e}"))?;
    result?;
    if !unpacked.success() || !Path::new(&m.system).join("bin/switch-to-configuration").exists() {
        return Err("the file does not contain a complete system".into());
    }
    let before = current()?;
    run(Command::new("nix-env").args(["--profile", PROFILE, "--set", &m.system]))?;
    start_next(&m.system, before, data)
}

/// Makes an installed release run after the next restart.
pub fn choose(number: u32, data: &Path) -> Result<(), String> {
    let system = fs::canonicalize(link(number)).map_err(|_| "there is no such release".to_string())?;
    let before = current()?;
    switch_profile(number)?;
    start_next(&system.to_string_lossy(), before, data)
}

/// Number of the release that would run after a restart.
fn current() -> Result<u32, String> {
    list().iter().find(|r| r.next).map(|r| r.number).ok_or_else(|| "this system does not support upgrades".into())
}

fn switch_profile(number: u32) -> Result<(), String> {
    run(Command::new("nix-env").args(["--profile", PROFILE, "--switch-generation", &number.to_string()]))
}

fn boot_loader(system: &str) -> Result<(), String> {
    run(Command::new(format!("{system}/bin/switch-to-configuration")).arg("boot"))
}

fn start_next(system: &str, before: u32, data: &Path) -> Result<(), String> {
    let plan = Plan { version: version(system.as_ref()), system: system.into(), boot: boot_id() };
    let file = plan_file(data);
    let done = serde_json::to_vec(&plan).map_err(io::Error::other).and_then(|b| fs::write(&file, b)).map_err(|e| e.to_string());
    done.and_then(|()| boot_loader(system)).map_err(|e| {
        // Leave everything as it was.
        let _ = fs::remove_file(&file);
        let back = switch_profile(before).and_then(|()| boot_loader(&link(before).to_string_lossy()));
        match back {
            Ok(()) => e,
            Err(b) => format!("{e}\nreturning to the old release also failed: {b}"),
        }
    })
}

/// Deletes old releases, except those that run or will run.
fn make_room() -> Result<(), String> {
    let old: Vec<_> = list().into_iter().filter(|r| !r.running && !r.next).skip(KEEP - 1).map(|r| r.number.to_string()).collect();
    if !old.is_empty() {
        run(Command::new("nix-env").args(["--profile", PROFILE, "--delete-generations"]).args(old))?;
    }
    run(Command::new("nix-store").arg("--gc").stdout(Stdio::null()))
}

/// Whether this start is the first one of a planned release.
#[derive(Debug, PartialEq)]
enum Outcome {
    Nothing,
    Works(String),
    /// The machine came back with another release.
    Failed(String),
}

fn outcome(plan: Option<&Plan>, booted: &Path, boot: &str) -> Outcome {
    match plan {
        None => Outcome::Nothing,
        Some(p) if p.boot == boot => Outcome::Nothing,
        Some(p) if booted == Path::new(&p.system) => Outcome::Works(p.version.clone()),
        Some(p) => Outcome::Failed(p.version.clone()),
    }
}

/// Makes the running release permanent and deletes the one that failed, so it
/// can be installed again.
fn forget(failed: Option<&str>, booted: &str) -> Result<(), String> {
    switch_profile(find(booted).ok_or("the running release is not installed")?)?;
    if let Some(n) = failed.and_then(find) {
        run(Command::new("nix-env").args(["--profile", PROFILE, "--delete-generations", &n.to_string()]))?;
    }
    boot_loader(booted)
}

/// Marks this release as working, once the firewall is up with its
/// configuration. Returns what to record about an upgrade.
pub fn ready(data: &Path) -> Option<(Severity, &'static str, String)> {
    let file = plan_file(data);
    let plan: Option<Plan> = fs::read(&file).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let booted = fs::canonicalize(BOOTED).unwrap_or_default();
    let event = match outcome(plan.as_ref(), &booted, &boot_id()) {
        Outcome::Nothing => None,
        Outcome::Works(v) => Some((Severity::Notice, "release started", format!("version {v}"))),
        Outcome::Failed(v) => {
            if let Err(e) = forget(plan.map(|p| p.system).as_deref(), &booted.to_string_lossy()) {
                eprintln!("keeping the running release for the next start failed: {e}");
            }
            Some((Severity::Warning, "release failed", format!("version {v} did not start, back to {}", running())))
        }
    };
    if event.is_some() {
        let _ = fs::remove_file(&file);
    }
    if let Err(e) = fs::write(READY, "") {
        eprintln!("{READY}: {e}");
    }
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn file(key: &Ed25519KeyPair, body: &[u8], sha256: &[u8]) -> Vec<u8> {
        let manifest = format!(r#"{{"version":"2","system":"/nix/store/x","size":{},"sha256":"{}"}}"#, body.len(), hex(sha256)) + "\n";
        let signature = hex(key.sign(format!("{MAGIC}{manifest}").as_bytes()).as_ref());
        [format!("{MAGIC}{manifest}{signature}\n").as_bytes(), body].concat()
    }

    #[test]
    fn only_signed_and_complete_files() {
        let d = tempfile::tempdir().unwrap();
        let to = d.path().join("f");
        let key = || Ed25519KeyPair::generate().unwrap();
        let (own, other) = (key(), key());
        let keys = format!("{}\n{}\n", hex(own.public_key().as_ref()), hex(key().public_key().as_ref()));
        let body = vec![7; 3 << 20];
        let good = file(&own, &body, &Sha256::digest(&body));

        assert_eq!(receive(&good[..], &keys, &to).unwrap().version, "2");
        assert_eq!(fs::read(&to).unwrap(), body);
        fs::remove_file(&to).unwrap();

        let refused = |f: &[u8], keys: &str| receive(f, keys, &to).unwrap_err();
        assert_eq!(refused(&file(&other, &body, &Sha256::digest(&body)), &keys), "the signature is not valid");
        assert_eq!(refused(&good, ""), "the signature is not valid");
        let text = String::from_utf8_lossy(&good[..200]).replace("\"2\"", "\"3\"");
        assert_eq!(refused(text.as_bytes(), &keys), "the signature is not valid");
        for junk in [&b""[..], b"x", &[255; 9000], MAGIC.as_bytes()] {
            assert!(receive(junk, &keys, &to).is_err());
        }
        assert!(!to.exists(), "nothing is written without a signature");

        for bad in [&good[..good.len() - 1], &[&good[..], b"x"].concat(), &file(&own, &body, &[0; 32])] {
            assert_eq!(refused(bad, &keys), "the file is damaged or incomplete");
        }
    }

    #[test]
    fn outcomes() {
        let plan = Plan { version: "2".into(), system: "/nix/store/b".into(), boot: "one".into() };
        assert_eq!(outcome(None, "/nix/store/a".as_ref(), "two"), Outcome::Nothing);
        assert_eq!(outcome(Some(&plan), "/nix/store/a".as_ref(), "one"), Outcome::Nothing, "not restarted yet");
        assert_eq!(outcome(Some(&plan), "/nix/store/b".as_ref(), "two"), Outcome::Works("2".into()));
        assert_eq!(outcome(Some(&plan), "/nix/store/a".as_ref(), "two"), Outcome::Failed("2".into()));
    }
}
