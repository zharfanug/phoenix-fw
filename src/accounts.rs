//! Local administrators and the audit log, in `state.db`.

use crate::store::now;
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, path::Path};

const IDLE_SECONDS: u64 = 30 * 60;
const MAX_FAILS: u32 = 5;
const LOCK_SECONDS: u64 = 60;
pub const MIN_PASSWORD: usize = 12;

#[derive(Debug, PartialEq)]
pub enum Error {
    /// Something the administrator can correct.
    Refused(String),
    WrongLogin,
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

struct Session {
    user: String,
    expires: u64,
}

pub struct Accounts {
    db: Connection,
    /// By token hash. Only in memory: a restart logs everyone out.
    sessions: HashMap<[u8; 32], Session>,
    /// Failed logins by client address, with the time they are forgotten.
    fails: HashMap<String, (u32, u64)>,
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

fn matches(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

fn token_key(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn check_name(name: &str) -> Result<()> {
    let good = (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c));
    if good { Ok(()) } else { Err(Error::Refused("a name has 1 to 32 lower case letters, digits, dots or dashes".into())) }
}

impl Accounts {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS admin (name TEXT PRIMARY KEY, role TEXT NOT NULL, hash TEXT NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS token (name TEXT PRIMARY KEY, role TEXT NOT NULL, hash BLOB NOT NULL UNIQUE) STRICT;
             CREATE TABLE IF NOT EXISTS audit (
                 id INTEGER PRIMARY KEY, time INTEGER NOT NULL, user TEXT NOT NULL,
                 source TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL) STRICT;",
        )?;
        Ok(Accounts { db, sessions: HashMap::new(), fails: HashMap::new() })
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
        Ok(token)
    }

    pub fn delete_token(&mut self, name: &str) -> Result<()> {
        let n = self.db.execute("DELETE FROM token WHERE name = ?1", [name])?;
        if n == 0 { Err(Error::Refused("there is no such token".into())) } else { Ok(()) }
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
        if password.is_some() {
            self.sessions.retain(|_, s| s.user != name);
        }
        Ok(())
    }

    pub fn delete(&mut self, name: &str) -> Result<()> {
        self.guard_last_superuser(name)?;
        if self.db.execute("DELETE FROM admin WHERE name = ?1", [name])? == 0 {
            return Err(Error::Refused("there is no such administrator".into()));
        }
        self.sessions.retain(|_, s| s.user != name);
        Ok(())
    }

    /// Returns a session token. Takes as long for unknown names as for known
    /// ones, so names cannot be guessed by timing.
    pub fn login(&mut self, name: &str, password: &str, source: &str, now: u64) -> Result<String> {
        self.fails.retain(|_, (_, until)| *until > now);
        let count = self.fails.get(source).map_or(0, |f| f.0);
        if count >= MAX_FAILS {
            return Err(Error::Locked);
        }
        let ok = match self.get(name)? {
            Some((_, h)) => matches(password, &h),
            None => {
                hash(password)?;
                false
            }
        };
        if !ok {
            self.fails.insert(source.into(), (count + 1, now + LOCK_SECONDS));
            return Err(Error::WrongLogin);
        }
        self.fails.remove(source);
        self.sessions.retain(|_, s| s.expires > now);
        let token = random_text();
        self.sessions.insert(token_key(&token), Session { user: name.into(), expires: now + IDLE_SECONDS });
        Ok(token)
    }

    /// The administrator behind a token. Each use extends the session.
    pub fn session(&mut self, token: &str, now: u64) -> Result<Option<Account>> {
        let name = match self.sessions.get_mut(&token_key(token)) {
            Some(s) if s.expires > now => {
                s.expires = now + IDLE_SECONDS;
                s.user.clone()
            }
            _ => return Ok(None),
        };
        Ok(self.get(&name)?.map(|(role, _)| Account { name, role }))
    }

    pub fn logout(&mut self, token: &str) {
        self.sessions.remove(&token_key(token));
    }

    /// Records an action. Call it before the action, and give up if it fails,
    /// so nothing happens without a trace.
    pub fn audit(&mut self, user: &str, source: &str, action: &str, detail: &str) -> Result<()> {
        let sql = "INSERT INTO audit (time, user, source, action, detail) VALUES (?1, ?2, ?3, ?4, ?5)";
        self.db.execute(sql, params![now(), user, source, action, detail])?;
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

    fn open() -> Accounts {
        let mut a = Accounts::open(Path::new(":memory:")).unwrap();
        a.set("root", "superuser", Some(PW)).unwrap();
        a.set("bob", "readonly", Some(PW)).unwrap();
        a
    }

    #[test]
    fn sessions() {
        let mut a = open();
        let t = a.login("bob", PW, "ip", 0).unwrap();
        assert_eq!(a.session(&t, 1000).unwrap().unwrap().role, "readonly");
        a.set("bob", "helpdesk", None).unwrap();
        assert_eq!(a.session(&t, 2000).unwrap().unwrap().role, "helpdesk", "a new role counts at once");
        assert_eq!(a.session(&t, 2000 + IDLE_SECONDS).unwrap(), None, "idle");
        let t = a.login("bob", PW, "ip", 0).unwrap();
        a.set("bob", "readonly", Some("another long password")).unwrap();
        assert_eq!(a.session(&t, 1).unwrap(), None, "a new password ends sessions");
        assert_eq!(a.login("bob", PW, "ip", 0), Err(Error::WrongLogin));
    }

    #[test]
    fn guessing_is_limited_per_client() {
        let mut a = open();
        for name in ["bob", "bob", "nobody", "root", "bob"] {
            assert_eq!(a.login(name, "wrong", "bad", 10), Err(Error::WrongLogin));
        }
        assert_eq!(a.login("bob", PW, "bad", 20), Err(Error::Locked));
        assert!(a.login("bob", PW, "good", 20).is_ok());
        assert!(a.login("bob", PW, "bad", 10 + LOCK_SECONDS).is_ok());
    }

    #[test]
    fn tokens() {
        let mut a = open();
        let old = a.set_token("ci", "readonly").unwrap();
        let new = a.set_token("ci", "superuser").unwrap();
        assert_eq!(a.token(&old).unwrap(), None, "replaced");
        assert_eq!(a.token(&new).unwrap().unwrap(), Account { name: "token:ci".into(), role: "superuser".into() });
        assert_eq!(a.session(&new, 0).unwrap(), None, "not a session");
        a.delete_token("ci").unwrap();
        assert_eq!(a.token(&new).unwrap(), None);
        assert!(a.delete_token("ci").is_err() && a.set_token("a:b", "readonly").is_err());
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
