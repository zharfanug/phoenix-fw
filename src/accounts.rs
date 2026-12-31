//! Local administrators and the audit log, in `state.db`.

use crate::{
    devices::Device,
    directory,
    guard::{Block, Source},
    model::Config,
    store::{Secrets, now},
    syslog::{Forwarder, Severity},
    totp, wireguard,
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha_crypt::ShaCrypt;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};

const IDLE_SECONDS: u64 = 30 * 60;
/// The directory is asked again after this time, so people who left there
/// also leave here.
const DIRECTORY_SECONDS: u64 = 8 * 3600;
const MAX_FAILS: u32 = 5;
const LOCK_SECONDS: u64 = 60;
/// So many wrong logins from one address within the time are an attack.
const WRONG_LOGINS: u32 = 20;
const WRONG_SECONDS: u64 = 3600;
/// Blocks that were not made by an administrator. Senders can be forged, so
/// there must be an end.
const MAX_BLOCKS: u32 = 10_000;
pub const MIN_PASSWORD: usize = 12;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// Something the administrator can correct.
    Refused(String),
    WrongLogin,
    /// The password was right, but the account also has a code.
    CodeNeeded,
    WrongCode,
    Locked,
    Database(String),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Database(e.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Error::Refused(s) => s,
            Error::WrongLogin => "wrong user name or password",
            Error::CodeNeeded => "enter the code of your authenticator app",
            Error::WrongCode => "wrong code",
            Error::Locked => "too many failed logins, try again in a minute",
            Error::Database(e) => e,
        })
    }
}

impl std::error::Error for Error {}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Account {
    pub name: String,
    pub role: String,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct AuditEntry {
    pub time: u64,
    pub user: String,
    pub source: String,
    pub action: String,
    pub detail: String,
}

/// Whose password is kept here.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Service {
    /// The account that searches the directory.
    Ldap,
    Ospf,
    /// The login at the mail server.
    Email,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Service::Ldap => "ldap",
            Service::Ospf => "ospf",
            Service::Email => "email",
        }
    }
}

/// What the two firewalls of a pair share: everything but the audit log and
/// the sessions.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Shared {
    revision: (u64, u64),
    admins: Vec<(String, String, String)>,
    tokens: Vec<(String, String, Vec<u8>)>,
    mfa: Vec<(String, Vec<u8>, u64)>,
    secrets: Vec<(String, String)>,
    #[serde(default)]
    devices: Vec<Device>,
}

/// How to talk to the other firewall of a pair.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairKey {
    pub key: String,
    /// SHA-256 of the certificate of the other firewall.
    pub fingerprint: Vec<u8>,
}

/// Someone whose password was right.
#[derive(Debug, PartialEq)]
pub enum User {
    Local(String),
    /// With the groups they are in.
    Directory(String, Vec<String>),
}

impl User {
    /// The colon keeps people from the directory apart from local ones.
    pub fn account_name(&self) -> String {
        match self {
            User::Local(n) => n.clone(),
            User::Directory(n, _) => format!("ldap:{n}"),
        }
    }
}

struct Session {
    user: String,
    /// Only for people from the directory.
    groups: Option<Vec<String>>,
    /// Moves with each use.
    expires: u64,
    /// Never moves.
    ends: u64,
    /// Counts only in the VPN portal.
    portal: bool,
    /// Codes being set up.
    new_mfa: Option<[u8; 20]>,
}

pub struct Accounts {
    db: Connection,
    /// By token hash. Only in memory: a restart logs everyone out.
    sessions: HashMap<[u8; 32], Session>,
    /// Failed logins by client address, and failed codes by account, with the time they are forgotten.
    fails: HashMap<String, (u32, u64)>,
    /// Wrong logins by address, and when to forget them.
    wrong: HashMap<String, (u32, u64)>,
    /// Gets a copy of the audit log.
    syslog: Arc<Forwarder>,
}

/// Random text with 160 bits, for tokens and first passwords.
pub fn random_text() -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system has no random source");
    b.iter().map(|x| char::from(LETTERS[usize::from(x % 32)])).collect()
}

fn hash(password: &str) -> Result<String> {
    let h: PasswordHash = Argon2::default().hash_password(password.as_bytes()).map_err(|e| Error::Database(e.to_string()))?;
    Ok(h.to_string())
}

/// Whether this is a password in the form of `/etc/shadow` that we can check.
pub fn is_crypt(hash: &str) -> bool {
    ["$5$", "$6$"].iter().any(|p| hash.starts_with(p))
}

fn matches(password: &str, hash: &str) -> bool {
    if is_crypt(hash) {
        return ShaCrypt::default().verify_password(password.as_bytes(), hash).is_ok();
    }
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

fn insert_device(db: &Connection, d: &Device) -> rusqlite::Result<()> {
    let sql = "INSERT INTO device VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
    db.execute(sql, params![d.id, d.owner, d.name, d.public_key.to_string(), d.address.to_string(), d.created, d.blocked]).map(drop)
}

fn token_key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn not_a_session() -> Error {
    Error::Refused("only people have codes, tokens do not".into())
}

fn put_block(db: &Connection, b: &Block) -> rusqlite::Result<()> {
    let source = serde_json::to_value(b.source).ok().and_then(|v| v.as_str().map(String::from));
    let sql = "INSERT OR REPLACE INTO block VALUES (?1, ?2, ?3, ?4)";
    db.execute(sql, params![b.address, b.reason, source, b.until]).map(drop)
}

pub fn check_name(name: &str) -> Result<()> {
    let good = (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
    if good { Ok(()) } else { Err(Error::Refused("a name has 1 to 32 lower case letters, digits, dots or dashes".into())) }
}

impl Accounts {
    pub fn open(path: &Path, syslog: Arc<Forwarder>) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS admin (name TEXT PRIMARY KEY, role TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS token (name TEXT PRIMARY KEY, role TEXT NOT NULL, hash BLOB NOT NULL UNIQUE) STRICT;
             CREATE TABLE IF NOT EXISTS mfa (name TEXT PRIMARY KEY, secret BLOB NOT NULL, last INTEGER NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS secret (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS device (
                 id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE,
                 address TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, blocked INTEGER NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS block (
                 address TEXT PRIMARY KEY, reason TEXT NOT NULL, source TEXT NOT NULL, until INTEGER NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS own (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS audit (
                 id INTEGER PRIMARY KEY, time INTEGER NOT NULL, user TEXT NOT NULL,
                 source TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL) STRICT;",
        )?;
        Ok(Accounts { db, sessions: HashMap::new(), fails: HashMap::new(), wrong: HashMap::new(), syslog })
    }

    /// A value that belongs to this firewall alone, not to a pair.
    fn own<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let q = self.db.query_row("SELECT value FROM own WHERE name = ?1", [name], |r| r.get::<_, String>(0));
        q.optional()?.map(|v| serde_json::from_str(&v).map_err(|e| Error::Database(e.to_string()))).transpose()
    }

    fn set_own(&self, name: &str, value: &impl Serialize) -> Result<()> {
        let value = serde_json::to_string(value).map_err(|e| Error::Database(e.to_string()))?;
        self.db.execute("INSERT OR REPLACE INTO own VALUES (?1, ?2)", [name, &value])?;
        Ok(())
    }

    /// Which firewall of a pair this is, 1 or 2.
    pub fn node(&self) -> Result<u8> {
        Ok(self.own("node")?.unwrap_or(1))
    }

    pub fn set_node(&mut self, node: u8) -> Result<()> {
        self.set_own("node", &node)
    }

    pub fn pair(&self) -> Result<Option<PairKey>> {
        self.own("pair")
    }

    pub fn set_pair(&mut self, p: &PairKey) -> Result<()> {
        self.set_own("pair", p)
    }

    /// Grows with each change of accounts. The higher one of a pair counts;
    /// the time of the change decides between equal ones.
    pub fn revision(&self) -> Result<(u64, u64)> {
        Ok(self.own("revision")?.unwrap_or_default())
    }

    /// Marks a change that the other firewall must get.
    fn changed(&self) -> Result<()> {
        self.set_own("revision", &(self.revision()?.0 + 1, now()))
    }

    pub fn shared(&self) -> Result<Shared> {
        fn all<T>(db: &Connection, sql: &str, row: fn(&rusqlite::Row) -> rusqlite::Result<T>) -> Result<Vec<T>> {
            Ok(db.prepare(sql)?.query_map([], row)?.collect::<rusqlite::Result<_>>()?)
        }
        let three = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?));
        Ok(Shared {
            revision: self.revision()?,
            admins: all(&self.db, "SELECT name, role, hash FROM admin ORDER BY name", three)?,
            tokens: all(&self.db, "SELECT name, role, hash FROM token ORDER BY name", |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?,
            mfa: all(&self.db, "SELECT name, secret, last FROM mfa ORDER BY name", |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?,
            secrets: all(&self.db, "SELECT name, value FROM secret ORDER BY name", |r| Ok((r.get(0)?, r.get(1)?)))?,
            devices: self.devices()?,
        })
    }

    /// Takes over the accounts of the other firewall. Sessions of local
    /// administrators whose password differs end.
    pub fn replace(&mut self, s: &Shared) -> Result<()> {
        if !s.admins.iter().any(|(_, role, _)| role == crate::access::SUPERUSER) {
            return Err(Error::Refused("the other firewall sent no superuser".into()));
        }
        let before: HashMap<_, _> = self.shared()?.admins.into_iter().map(|(name, _, hash)| (name, hash)).collect();
        // A code that was used here must stay used.
        let used: HashMap<_, _> = self.shared()?.mfa.into_iter().map(|(name, secret, last)| ((name, secret), last)).collect();
        let t = self.db.transaction()?;
        t.execute_batch("DELETE FROM admin; DELETE FROM token; DELETE FROM mfa; DELETE FROM secret; DELETE FROM device;")?;
        for (name, role, hash) in &s.admins {
            t.execute("INSERT INTO admin VALUES (?1, ?2, ?3)", [name, role, hash])?;
        }
        for (name, role, hash) in &s.tokens {
            t.execute("INSERT INTO token VALUES (?1, ?2, ?3)", params![name, role, hash])?;
        }
        for (name, secret, last) in &s.mfa {
            let last = used.get(&(name.clone(), secret.clone())).unwrap_or(&0).max(last);
            t.execute("INSERT INTO mfa VALUES (?1, ?2, ?3)", params![name, secret, last])?;
        }
        for (name, value) in &s.secrets {
            t.execute("INSERT INTO secret VALUES (?1, ?2)", [name, value])?;
        }
        for d in &s.devices {
            insert_device(&t, d)?;
        }
        let revision = serde_json::to_string(&s.revision).map_err(|e| Error::Database(e.to_string()))?;
        t.execute("INSERT OR REPLACE INTO own VALUES ('revision', ?1)", [revision])?;
        t.commit()?;
        let after: HashMap<_, _> = s.admins.iter().map(|(name, _, hash)| (name, hash)).collect();
        self.sessions
            .retain(|_, s| s.groups.is_some() || (after.contains_key(&s.user) && after.get(&s.user).copied() == before.get(&s.user)));
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<Account>> {
        let mut q = self.db.prepare("SELECT name, role FROM admin ORDER BY name")?;
        let rows = q.query_map([], |r| Ok(Account { name: r.get(0)?, role: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn tokens(&self) -> Result<Vec<Account>> {
        let mut q = self.db.prepare("SELECT name, role FROM token ORDER BY name")?;
        let rows = q.query_map([], |r| Ok(Account { name: r.get(0)?, role: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Creates an API token, or replaces the one with this name. The token is
    /// returned once and only its hash is kept.
    pub fn set_token(&mut self, name: &str, role: &str) -> Result<String> {
        check_name(name)?;
        let token = random_text();
        let sql = "INSERT INTO token VALUES (?1, ?2, ?3) ON CONFLICT (name) DO UPDATE SET role = ?2, hash = ?3";
        self.db.execute(sql, params![name, role, token_key(&token)])?;
        self.changed()?;
        Ok(token)
    }

    pub fn delete_token(&mut self, name: &str) -> Result<()> {
        let n = self.db.execute("DELETE FROM token WHERE name = ?1", [name])?;
        if n == 0 { Err(Error::Refused("there is no such token".into())) } else { self.changed() }
    }

    /// The account an API token stands for. The colon keeps its name apart from
    /// those of people.
    pub fn token(&self, token: &str) -> Result<Option<Account>> {
        let q = self.db.query_row("SELECT name, role FROM token WHERE hash = ?1", [token_key(token)], |r| {
            Ok(Account { name: format!("token:{}", r.get::<_, String>(0)?), role: r.get(1)? })
        });
        Ok(q.optional()?)
    }

    fn get(&self, name: &str) -> Result<Option<(String, String)>> {
        let q = self.db.query_row("SELECT role, hash FROM admin WHERE name = ?1", [name], |r| Ok((r.get(0)?, r.get(1)?)));
        Ok(q.optional()?)
    }

    /// Someone must always be able to manage accounts.
    fn guard_last_superuser(&self, name: &str) -> Result<()> {
        let sql = "SELECT count(*) FROM admin WHERE role = 'superuser' AND name <> ?1";
        let others: u32 = self.db.query_row(sql, [name], |r| r.get(0))?;
        let is_one = self.get(name)?.is_some_and(|(role, _)| role == crate::access::SUPERUSER);
        if is_one && others == 0 { Err(Error::Refused("this is the last superuser".into())) } else { Ok(()) }
    }

    /// Creates an administrator, or changes the role and optionally the password.
    pub fn set(&mut self, name: &str, role: &str, password: Option<&str>) -> Result<()> {
        check_name(name)?;
        if password.is_some_and(|p| p.chars().count() < MIN_PASSWORD || p.len() > 1024) {
            return Err(Error::Refused(format!("a password needs at least {MIN_PASSWORD} characters")));
        }
        let old = self.get(name)?;
        let new_hash = match (password, &old) {
            (Some(p), _) => hash(p)?,
            (None, Some((_, h))) => h.clone(),
            (None, None) => return Err(Error::Refused("a new administrator needs a password".into())),
        };
        if role != crate::access::SUPERUSER {
            self.guard_last_superuser(name)?;
        }
        let sql = "INSERT INTO admin VALUES (?1, ?2, ?3) ON CONFLICT (name) DO UPDATE SET role = ?2, hash = ?3";
        self.db.execute(sql, params![name, role, new_hash])?;
        self.changed()?;
        if password.is_some() {
            self.sessions.retain(|_, s| s.user != name);
        }
        Ok(())
    }

    /// Creates an administrator whose password we only know as [`is_crypt`].
    /// The first login replaces it with our own, stronger kind.
    pub fn set_hashed(&mut self, name: &str, role: &str, crypt: &str) -> Result<()> {
        check_name(name)?;
        self.db.execute("INSERT OR REPLACE INTO admin VALUES (?1, ?2, ?3)", [name, role, crypt])?;
        Ok(())
    }

    pub fn delete(&mut self, name: &str) -> Result<()> {
        self.guard_last_superuser(name)?;
        if self.db.execute("DELETE FROM admin WHERE name = ?1", [name])? == 0 {
            return Err(Error::Refused("there is no such administrator".into()));
        }
        self.db.execute("DELETE FROM mfa WHERE name = ?1", [name])?;
        self.db.execute("DELETE FROM device WHERE owner = ?1", [name])?;
        self.changed()?;
        self.sessions.retain(|_, s| s.user != name);
        Ok(())
    }

    pub fn is_local(&self, name: &str) -> Result<bool> {
        Ok(self.get(name)?.is_some())
    }

    /// Counts one try, before it is made, so parallel guesses count too.
    pub fn attempt(&mut self, key: &str, now: u64) -> Result<()> {
        self.fails.retain(|_, (_, until)| *until > now);
        let count = self.fails.get(key).map_or(0, |f| f.0);
        if count >= MAX_FAILS {
            return Err(Error::Locked);
        }
        self.fails.insert(key.into(), (count + 1, now + LOCK_SECONDS));
        Ok(())
    }

    /// Counts wrong logins of an address. Returns whether it is an attacker.
    pub fn is_guessing(&mut self, source: &str, now: u64) -> bool {
        self.wrong.retain(|_, (_, until)| *until > now);
        let (count, _) = self.wrong.entry(source.into()).or_insert((0, now + WRONG_SECONDS));
        *count += 1;
        let enough = *count >= WRONG_LOGINS;
        if enough {
            self.wrong.remove(source);
        }
        enough
    }

    /// The blocked addresses.
    pub fn blocks(&self, now: u64) -> Result<Vec<Block>> {
        let mut q = self.db.prepare("SELECT address, reason, source, until FROM block WHERE until > ?1 ORDER BY address")?;
        let rows = q.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, String>(2)?, r.get(3)?)))?;
        let mut out = Vec::new();
        for row in rows {
            let (address, reason, source, until) = row?;
            let source = serde_json::from_value(source.into()).map_err(|e| Error::Database(e.to_string()))?;
            out.push(Block { address, reason, source, until });
        }
        Ok(out)
    }

    /// Blocks an address, or for longer if it is already. Records it if it is
    /// new and not from an administrator.
    pub fn block(&mut self, b: &Block, now: u64) -> Result<()> {
        self.db.execute("DELETE FROM block WHERE until <= ?1", [now])?;
        let manual = b.source == Source::Administrator;
        let q = self.db.query_row("SELECT until FROM block WHERE address = ?1", [&b.address], |r| r.get::<_, u64>(0));
        let old = q.optional()?;
        // The rest of the time is not exact.
        if !manual && old.is_some_and(|o| o + 60 >= b.until) {
            return Ok(());
        }
        let automatic = "SELECT count(*) FROM block WHERE source <> 'administrator'";
        if !manual && old.is_none() && self.db.query_row(automatic, [], |r| r.get::<_, u32>(0))? >= MAX_BLOCKS {
            return Ok(());
        }
        put_block(&self.db, b)?;
        if !manual && old.is_none() {
            self.event(Severity::Notice, "address blocked", &format!("{}: {}", b.address, b.reason))?;
        }
        Ok(())
    }

    pub fn unblock(&mut self, address: &str) -> Result<bool> {
        self.wrong.remove(address);
        Ok(self.db.execute("DELETE FROM block WHERE address = ?1", [address])? > 0)
    }

    /// Takes over the list of the active firewall.
    pub fn replace_blocks(&mut self, all: &[Block]) -> Result<()> {
        let t = self.db.transaction()?;
        t.execute("DELETE FROM block", [])?;
        for b in all {
            put_block(&t, b)?;
        }
        Ok(t.commit()?)
    }

    /// Takes one try back, because it was no wrong guess.
    pub fn forgive(&mut self, key: &str) {
        if let Some(f) = self.fails.get_mut(key) {
            f.0 = f.0.saturating_sub(1);
        }
    }

    /// Checks the password of a local administrator. Takes as long for unknown
    /// names as for known ones, so names cannot be guessed by timing.
    pub fn check_password(&self, name: &str, password: &str) -> Result<()> {
        let ok = match self.get(name)? {
            Some((_, h)) => {
                let ok = matches(password, &h);
                if ok && is_crypt(&h) {
                    self.db.execute("UPDATE admin SET hash = ?2 WHERE name = ?1", [name, &hash(password)?])?;
                }
                ok
            }
            None => {
                hash(password)?;
                false
            }
        };
        if ok { Ok(()) } else { Err(Error::WrongLogin) }
    }

    /// The second half of a login, after the password was right: asks for the
    /// code if there is one, and returns a session token.
    pub fn finish_login(&mut self, user: &User, code: Option<&str>, source: &str, now: u64, portal: bool) -> Result<String> {
        let name = user.account_name();
        if self.has_mfa(&name)? {
            match code.filter(|c| !c.trim().is_empty()) {
                Some(c) => self.check_code(&name, c, now)?,
                None => {
                    self.forgive(source);
                    return Err(Error::CodeNeeded);
                }
            }
        }
        self.fails.remove(source);
        self.sessions.retain(|_, s| s.expires > now && s.ends > now);
        let (groups, ends) = match user {
            User::Local(_) => (None, u64::MAX),
            User::Directory(_, groups) => (Some(groups.clone()), now + DIRECTORY_SECONDS),
        };
        let token = random_text();
        self.sessions.insert(token_key(&token), Session { user: name, groups, expires: now + IDLE_SECONDS, ends, portal, new_mfa: None });
        Ok(token)
    }

    /// The administrator behind a token. Each use extends the session. The role
    /// of someone from the directory follows the current group list.
    pub fn session(&mut self, token: &str, now: u64, c: &Config, portal: bool) -> Result<Option<Account>> {
        let (name, groups) = match self.sessions.get_mut(&token_key(token)) {
            Some(s) if s.portal == portal && s.expires > now && s.ends > now => {
                s.expires = now + IDLE_SECONDS;
                (s.user.clone(), s.groups.clone())
            }
            _ => return Ok(None),
        };
        let role = match groups {
            None => self.get(&name)?.map(|(role, _)| role),
            Some(_) if c.ldap.servers.is_empty() => None,
            Some(g) => directory::role(&g, &c.ldap_groups),
        };
        Ok(role.map(|role| Account { name, role }))
    }

    fn mfa(&self, name: &str) -> Result<Option<(Vec<u8>, u64)>> {
        let q = self.db.query_row("SELECT secret, last FROM mfa WHERE name = ?1", [name], |r| Ok((r.get(0)?, r.get(1)?)));
        Ok(q.optional()?)
    }

    pub fn has_mfa(&self, name: &str) -> Result<bool> {
        Ok(self.mfa(name)?.is_some())
    }

    /// Everyone who logs in with a code.
    pub fn mfa_names(&self) -> Result<Vec<String>> {
        let mut q = self.db.prepare("SELECT name FROM mfa ORDER BY name")?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Checks a code and marks it as used. Wrong ones count per account, so
    /// guessing from many addresses does not help.
    fn check_code(&mut self, name: &str, code: &str, now: u64) -> Result<()> {
        let Some((secret, last)) = self.mfa(name)? else { return Err(Error::Refused("no code is set up".into())) };
        let key = format!("code of {name}");
        self.attempt(&key, now)?;
        let step = totp::check(&secret, code, now, last).ok_or(Error::WrongCode)?;
        self.db.execute("UPDATE mfa SET last = ?2 WHERE name = ?1", params![name, step])?;
        self.fails.remove(&key);
        Ok(())
    }

    /// Starts to set up codes. They count only after [`Self::confirm_mfa`].
    pub fn new_mfa(&mut self, token: &str) -> Result<[u8; 20]> {
        let Some(name) = self.sessions.get(&token_key(token)).map(|s| s.user.clone()) else { return Err(not_a_session()) };
        if self.has_mfa(&name)? {
            return Err(Error::Refused("codes are already on, turn them off first".into()));
        }
        let secret = totp::new_secret();
        if let Some(s) = self.sessions.get_mut(&token_key(token)) {
            s.new_mfa = Some(secret);
        }
        Ok(secret)
    }

    /// Turns codes on, once the app has shown a correct one.
    pub fn confirm_mfa(&mut self, token: &str, code: &str, now: u64) -> Result<()> {
        let s = self.sessions.get_mut(&token_key(token)).ok_or_else(not_a_session)?;
        let secret = s.new_mfa.ok_or_else(|| Error::Refused("start the setup first".into()))?;
        let step =
            totp::check(&secret, code, now, 0).ok_or_else(|| Error::Refused("the code is wrong, check the clock of the phone".into()))?;
        s.new_mfa = None;
        let name = s.user.clone();
        // Another session may have finished first.
        let n = self.db.execute("INSERT OR IGNORE INTO mfa VALUES (?1, ?2, ?3)", params![name, secret, step])?;
        if n == 0 { Err(Error::Refused("codes are already on".into())) } else { self.changed() }
    }

    /// Turns the own codes off. Needs a last one.
    pub fn stop_mfa(&mut self, name: &str, code: &str, now: u64) -> Result<()> {
        self.check_code(name, code, now)?;
        self.delete_mfa(name)
    }

    pub fn delete_mfa(&mut self, name: &str) -> Result<()> {
        let n = self.db.execute("DELETE FROM mfa WHERE name = ?1", [name])?;
        if n == 0 { Err(Error::Refused("this account has no codes".into())) } else { self.changed() }
    }

    /// Empty if not set.
    pub fn password_of(&self, s: Service) -> Result<String> {
        let q = self.db.query_row("SELECT value FROM secret WHERE name = ?1", [s.name()], |r| r.get(0));
        Ok(q.optional()?.unwrap_or_default())
    }

    pub fn set_password_of(&mut self, s: Service, password: &str) -> Result<()> {
        // It goes into a file with one setting per line.
        if s == Service::Ospf && !(password.len() <= 16 && password.chars().all(|c| c.is_ascii_graphic())) {
            return Err(Error::Refused("the password may have 16 letters, digits and signs, without spaces".into()));
        }
        self.db.execute("INSERT OR REPLACE INTO secret VALUES (?1, ?2)", [s.name(), password])?;
        self.changed()
    }

    pub fn secrets(&mut self) -> Result<Secrets> {
        Ok(Secrets {
            vpn_key: self.vpn_key()?,
            ospf_password: self.password_of(Service::Ospf)?,
            devices: self.devices()?,
            keys: self.keys()?,
        })
    }

    /// Private keys of certificates.
    pub fn keys(&self) -> Result<BTreeMap<String, String>> {
        let mut q = self.db.prepare("SELECT substr(name, 5), value FROM secret WHERE name LIKE 'key:%'")?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    pub fn add_key(&mut self, id: &str, pem: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO secret VALUES ('key:' || ?1, ?2)", [id, pem])?;
        self.changed()
    }

    pub fn delete_key(&mut self, id: &str) -> Result<()> {
        if self.db.execute("DELETE FROM secret WHERE name = 'key:' || ?1", [id])? == 0 {
            return Err(Error::Refused("there is no such key".into()));
        }
        self.changed()
    }

    /// The private key of all WireGuard tunnels, which a pair shares. The first
    /// call creates it.
    pub fn vpn_key(&mut self) -> Result<String> {
        let q = self.db.query_row("SELECT value FROM secret WHERE name = 'wireguard'", [], |r| r.get(0));
        if let Some(key) = q.optional()? {
            return Ok(key);
        }
        let key = wireguard::new_key();
        self.db.execute("INSERT INTO secret VALUES ('wireguard', ?1)", [&key])?;
        self.changed()?;
        Ok(key)
    }

    pub fn devices(&self) -> Result<Vec<Device>> {
        let mut q = self.db.prepare("SELECT id, owner, name, public_key, address, created, blocked FROM device ORDER BY owner, name")?;
        let rows = q.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?, r.get(5)?, r.get(6)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, owner, name, key, address, created, blocked) = row?;
            let damaged = || Error::Database("a VPN device is damaged".into());
            let public_key = key.parse().map_err(|_| damaged())?;
            out.push(Device { id, owner, name, public_key, address: address.parse().map_err(|_| damaged())?, created, blocked });
        }
        Ok(out)
    }

    pub fn add_device(&mut self, d: &Device) -> Result<()> {
        insert_device(&self.db, d)?;
        self.changed()
    }

    pub fn delete_device(&mut self, id: &str) -> Result<()> {
        self.db.execute("DELETE FROM device WHERE id = ?1", [id])?;
        self.changed()
    }

    /// Blocks the devices of someone, or allows them again. Returns whether
    /// that changed anything.
    pub fn block_devices(&mut self, owner: &str, blocked: bool) -> Result<bool> {
        let n = self.db.execute("UPDATE device SET blocked = ?2 WHERE owner = ?1 AND blocked <> ?2", params![owner, blocked])?;
        if n > 0 {
            self.changed()?;
        }
        Ok(n > 0)
    }

    pub fn logout(&mut self, token: &str) {
        self.sessions.remove(&token_key(token));
    }

    /// Records an action. Call it before the action, and give up if it fails,
    /// so nothing happens without a trace.
    pub fn audit(&mut self, user: &str, source: &str, action: &str, detail: &str) -> Result<()> {
        let sql = "INSERT INTO audit (time, user, source, action, detail) VALUES (?1, ?2, ?3, ?4, ?5)";
        let e = AuditEntry { time: now(), user: user.into(), source: source.into(), action: action.into(), detail: detail.into() };
        self.db.execute(sql, params![e.time, e.user, e.source, e.action, e.detail])?;
        let severity = if action.ends_with("failed") { Severity::Warning } else { Severity::Info };
        self.syslog.send("audit", severity, &e);
        Ok(())
    }

    /// Records something the firewall noticed or did by itself.
    pub fn event(&mut self, severity: Severity, action: &str, detail: &str) -> Result<()> {
        let sql = "INSERT INTO audit (time, user, source, action, detail) VALUES (?1, 'system', '', ?2, ?3)";
        self.db.execute(sql, params![now(), action, detail])?;
        self.syslog.send("event", severity, &serde_json::json!({"action": action, "detail": detail}));
        Ok(())
    }

    /// The newest entries first.
    pub fn audit_log(&self, limit: u32) -> Result<Vec<AuditEntry>> {
        let mut q = self.db.prepare("SELECT time, user, source, action, detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = q.query_map([limit], |r| {
            Ok(AuditEntry { time: r.get(0)?, user: r.get(1)?, source: r.get(2)?, action: r.get(3)?, detail: r.get(4)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";

    #[test]
    fn blocked_addresses() {
        let mut a = Accounts::open(Path::new(":memory:"), Arc::default()).unwrap();
        let b = |address: &str, source, until| Block { address: address.into(), reason: "why".into(), source, until };
        a.block(&b("192.0.2.1", Source::Scan, 1000), 0).unwrap();
        a.block(&b("192.0.2.1", Source::Sites, 1030), 0).unwrap();
        assert_eq!(a.blocks(0).unwrap(), [b("192.0.2.1", Source::Scan, 1000)], "nearly the same");
        a.block(&b("192.0.2.1", Source::Sites, 5000), 0).unwrap();
        a.block(&b("192.0.2.0/24", Source::Administrator, 500), 0).unwrap();
        assert_eq!(a.blocks(0).unwrap().len(), 2);
        assert_eq!(a.blocks(500).unwrap(), [b("192.0.2.1", Source::Sites, 5000)]);
        assert_eq!(a.audit_log(9).unwrap().iter().filter(|e| e.action == "address blocked").count(), 1);
        a.block(&b("192.0.2.1", Source::Administrator, 700), 0).unwrap();
        assert_eq!(a.blocks(600).unwrap()[0].until, 700, "an administrator decides");
        assert!(a.unblock("192.0.2.1").unwrap() && !a.unblock("192.0.2.1").unwrap());
        a.replace_blocks(&[b("192.0.2.7", Source::Login, 900)]).unwrap();
        assert_eq!(a.blocks(0).unwrap(), [b("192.0.2.7", Source::Login, 900)]);

        assert_eq!((0..20).filter(|_| a.is_guessing("192.0.2.9", 0)).count(), 1);
        assert!(!(0..19).any(|_| a.is_guessing("192.0.2.9", 10)));
        assert!(!a.is_guessing("192.0.2.9", 10 + WRONG_SECONDS), "long ago");
    }

    fn open() -> Accounts {
        let mut a = Accounts::open(Path::new(":memory:"), Arc::default()).unwrap();
        a.set("root", "superuser", Some(PW)).unwrap();
        a.set("bob", "readonly", Some(PW)).unwrap();
        a
    }

    /// Both halves of a local login.
    fn login(a: &mut Accounts, name: &str, password: &str, code: Option<&str>, source: &str, now: u64) -> Result<String> {
        a.attempt(source, now)?;
        a.check_password(name, password)?;
        a.finish_login(&User::Local(name.into()), code, source, now, false)
    }

    fn role(a: &mut Accounts, token: &str, now: u64) -> Option<String> {
        a.session(token, now, &Config::empty("fw".parse().unwrap()), false).unwrap().map(|a| a.role)
    }

    #[test]
    fn password_from_proxmox() {
        let mut a = open();
        // openssl passwd -5 -salt saltsalt "correct horse battery"
        a.set_hashed("admin", "superuser", "$5$saltsalt$lJBntEo62mus/ovk43htFvkabtoMEkzjosQqenAm4h8").unwrap();
        assert_eq!(login(&mut a, "admin", "wrong", None, "ip", 0), Err(Error::WrongLogin));
        login(&mut a, "admin", PW, None, "ip", 0).unwrap();
        assert!(a.get("admin").unwrap().unwrap().1.starts_with("$argon2id$"));
        login(&mut a, "admin", PW, None, "ip", 0).unwrap();
    }

    #[test]
    fn sessions() {
        let mut a = open();
        let t = login(&mut a, "bob", PW, None, "ip", 0).unwrap();
        assert_eq!(role(&mut a, &t, 1000).unwrap(), "readonly");
        a.set("bob", "helpdesk", None).unwrap();
        assert_eq!(role(&mut a, &t, 2000).unwrap(), "helpdesk", "a new role counts at once");
        assert_eq!(role(&mut a, &t, 2000 + IDLE_SECONDS), None, "idle");
        let t = login(&mut a, "bob", PW, None, "ip", 0).unwrap();
        a.set("bob", "readonly", Some("another long password")).unwrap();
        assert_eq!(role(&mut a, &t, 1), None, "a new password ends sessions");
        assert_eq!(login(&mut a, "bob", PW, None, "ip", 0), Err(Error::WrongLogin));
    }

    #[test]
    fn guessing_is_limited_per_client() {
        let mut a = open();
        for name in ["bob", "bob", "nobody", "root", "bob"] {
            assert_eq!(login(&mut a, name, "wrong", None, "bad", 10), Err(Error::WrongLogin));
        }
        assert_eq!(login(&mut a, "bob", PW, None, "bad", 20), Err(Error::Locked));
        assert!(login(&mut a, "bob", PW, None, "good", 20).is_ok());
        assert!(login(&mut a, "bob", PW, None, "bad", 10 + LOCK_SECONDS).is_ok());
    }

    #[test]
    fn tokens() {
        let mut a = open();
        let old = a.set_token("ci", "readonly").unwrap();
        let new = a.set_token("ci", "superuser").unwrap();
        assert_eq!(a.token(&old).unwrap(), None, "replaced");
        assert_eq!(a.token(&new).unwrap().unwrap(), Account { name: "token:ci".into(), role: "superuser".into() });
        assert_eq!(role(&mut a, &new, 0), None, "not a session");
        a.delete_token("ci").unwrap();
        assert_eq!(a.token(&new).unwrap(), None);
        assert!(a.delete_token("ci").is_err() && a.set_token("a:b", "readonly").is_err());
    }

    #[test]
    fn codes() {
        let mut a = open();
        let t = login(&mut a, "bob", PW, None, "ip", 3000).unwrap();
        assert!(a.confirm_mfa(&t, "123456", 3000).is_err(), "not started");
        let secret = a.new_mfa(&t).unwrap();
        let code = |now: u64| totp::code(&secret, now / totp::STEP_SECONDS);
        let first = code(3000);
        login(&mut a, "bob", PW, None, "ip", 3000).expect("counts only once confirmed");
        assert!(a.confirm_mfa(&t, "", 3000).is_err());
        a.confirm_mfa(&t, &first, 3000).unwrap();
        assert!(a.new_mfa(&t).is_err(), "a stolen session cannot replace it");

        for _ in 0..10 {
            assert_eq!(login(&mut a, "bob", PW, None, "ip", 3000), Err(Error::CodeNeeded), "asking is no failure");
        }
        assert_eq!(login(&mut a, "bob", "wrong", None, "ip", 3000), Err(Error::WrongLogin), "says nothing about codes");
        assert_eq!(login(&mut a, "bob", PW, Some(&first), "ip", 3000), Err(Error::WrongCode), "used before");
        login(&mut a, "bob", PW, Some(&code(3060)), "ip", 3060).unwrap();

        for n in 0..5 {
            assert_eq!(login(&mut a, "bob", PW, Some("x"), &n.to_string(), 3120), Err(Error::WrongCode));
        }
        let good = code(3120);
        assert_eq!(login(&mut a, "bob", PW, Some(&good), "new", 3120), Err(Error::Locked), "counts across addresses");
        assert!(a.stop_mfa("bob", "x", 3300).is_err());
        a.stop_mfa("bob", &code(3300), 3300).unwrap();
        login(&mut a, "bob", PW, None, "ip", 3300).unwrap();
        assert!(a.delete_mfa("bob").is_err());
    }

    #[test]
    fn directory_sessions() {
        let mut a = open();
        let mut c: Config = serde_json::from_value(serde_json::json!({
            "hostname": "fw", "ldap": {"servers": ["ipa"]}, "ldap_groups": [{"group": "cn=ops", "role": "readonly"}]
        }))
        .unwrap();
        // Has the name of a local superuser, but is someone else.
        let user = User::Directory("root".into(), vec!["cn=ops".into()]);
        let t = a.finish_login(&user, None, "ip", 0, false).unwrap();
        assert_eq!(a.session(&t, 1, &c, false).unwrap().unwrap(), Account { name: "ldap:root".into(), role: "readonly".into() });
        c.ldap_groups[0].role = "superuser".parse().unwrap();
        assert_eq!(a.session(&t, 2, &c, false).unwrap().unwrap().role, "superuser", "a new role counts at once");
        for now in (0..DIRECTORY_SECONDS).step_by(1000) {
            assert!(a.session(&t, now, &c, false).unwrap().is_some());
        }
        assert_eq!(a.session(&t, DIRECTORY_SECONDS, &c, false).unwrap(), None, "however busy");
        let t = a.finish_login(&user, None, "ip", 0, false).unwrap();
        c.ldap_groups.clear();
        assert_eq!(a.session(&t, 1, &c, false).unwrap(), None, "no role left");
    }

    #[test]
    fn sharing_with_the_other_firewall() {
        let (mut a, mut b) = (open(), open());
        let start = a.revision().unwrap().0;
        let token = a.set_token("ci", "readonly").unwrap();
        a.set("eve", "readonly", Some(PW)).unwrap();
        a.delete("bob").unwrap();
        a.set_password_of(Service::Ldap, "secret").unwrap();
        assert!(a.set_password_of(Service::Ospf, "two words").is_err());
        let phone = Device {
            id: "x".into(),
            owner: "ldap:ann".into(),
            name: "Phone".into(),
            public_key: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=".parse().unwrap(),
            address: [10, 8, 0, 3].into(),
            created: 1,
            blocked: false,
        };
        a.add_device(&phone).unwrap();
        assert!(!a.block_devices("ldap:ann", false).unwrap(), "no change");
        assert!(a.block_devices("ldap:ann", true).unwrap());
        assert_eq!(a.revision().unwrap().0, start + 6);

        b.set_node(2).unwrap();
        let bob = login(&mut b, "bob", PW, None, "ip", 0).unwrap();
        b.replace(&a.shared().unwrap()).unwrap();
        assert_eq!(b.shared().unwrap(), a.shared().unwrap());
        assert_eq!(b.devices().unwrap(), [Device { blocked: true, ..phone }]);
        assert_eq!((b.node().unwrap(), a.node().unwrap()), (2, 1), "not shared");
        assert_eq!(role(&mut b, &bob, 0), None, "deleted");
        assert!(b.token(&token).unwrap().is_some());

        // Taking changes over keeps people logged in, unless the password is new.
        let eve = login(&mut b, "eve", PW, None, "ip", 0).unwrap();
        let revision = b.revision().unwrap();
        assert_eq!(revision, a.revision().unwrap(), "logins are no change");
        a.set("eve", "superuser", None).unwrap();
        b.replace(&a.shared().unwrap()).unwrap();
        assert_eq!(role(&mut b, &eve, 0).unwrap(), "superuser");

        // Codes used on one firewall stay used there.
        let session = login(&mut a, "eve", PW, None, "ip", 3000).unwrap();
        let secret = a.new_mfa(&session).unwrap();
        a.confirm_mfa(&session, &totp::code(&secret, 100), 3000).unwrap();
        b.replace(&a.shared().unwrap()).unwrap();
        let next = totp::code(&secret, 102);
        login(&mut b, "eve", PW, Some(&next), "ip", 3060).unwrap();
        a.set("eve", "superuser", Some("another long password")).unwrap();
        b.replace(&a.shared().unwrap()).unwrap();
        assert_eq!(role(&mut b, &eve, 0), None);
        assert_eq!(login(&mut b, "eve", "another long password", Some(&next), "ip", 3060), Err(Error::WrongCode));

        let nobody = Shared { admins: vec![], ..a.shared().unwrap() };
        assert!(b.replace(&nobody).is_err());
    }

    #[test]
    fn last_superuser_stays() {
        let mut a = open();
        assert!(matches!(a.delete("root"), Err(Error::Refused(_))));
        assert!(matches!(a.set("root", "readonly", None), Err(Error::Refused(_))));
        a.set("eve", "superuser", Some(PW)).unwrap();
        a.delete("root").unwrap();
        assert_eq!(a.list().unwrap().len(), 2);
    }

    #[test]
    fn bad_input() {
        let mut a = open();
        for (name, pw) in [("Bob", Some(PW)), ("", Some(PW)), ("a b", Some(PW)), ("new", None), ("new", Some("short"))] {
            assert!(matches!(a.set(name, "readonly", pw), Err(Error::Refused(_))), "{name:?}");
        }
    }
}
