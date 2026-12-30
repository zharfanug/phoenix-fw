//! Candidate, running version and commit history on disk.
//!
//! A commit with a time limit is undone unless it is confirmed. That is decided
//! by [`Store::tick`] and [`Store::boot`] from what is on disk, so it also
//! works when the commit itself crashed the machine.

use crate::model::Config;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Puts a configuration into effect.
pub trait Apply {
    /// Tests a configuration without changing anything.
    fn check(&mut self, c: &Config) -> Result<(), String>;
    /// May leave a partial change behind on failure. The store then applies the
    /// previous version.
    fn apply(&mut self, c: &Config) -> Result<(), String>;
    /// Follows changes that are not configuration. Called every second.
    fn refresh(&mut self, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Meta {
    pub number: u32,
    /// Seconds since 1970.
    pub time: u64,
    pub author: String,
    pub comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Version {
    #[serde(flatten)]
    pub meta: Meta,
    pub config: Config,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// 0 before the first commit.
    pub running: u32,
    last: u32,
    pub pending: Option<Pending>,
}

/// A commit that is undone at `until` unless confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub previous: u32,
    pub until: u64,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The candidate has these problems.
    Invalid(Vec<String>),
    Apply(String),
    /// Not possible right now.
    Conflict(&'static str),
    NoSuchVersion(u32),
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "storage: {e}"),
            Error::Invalid(p) => write!(f, "the configuration has problems:\n{}", p.join("\n")),
            Error::Apply(e) => f.write_str(e),
            Error::Conflict(s) => f.write_str(s),
            Error::NoSuchVersion(n) => write!(f, "there is no version {n}"),
        }
    }
}

impl std::error::Error for Error {}

type Result<T, E = Error> = std::result::Result<T, E>;

pub struct Store<A> {
    dir: PathBuf,
    system: A,
    state: State,
    /// Used until something is committed.
    initial: Config,
    /// The version that should run, if this release cannot read it.
    unreadable: Option<u32>,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_secs()
}

impl<A: Apply> Store<A> {
    pub fn open(dir: impl Into<PathBuf>, system: A, initial: Config) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(dir.join("versions"))?;
        let state = read(&dir.join("state.json"))?.unwrap_or_default();
        let mut s = Store { dir, system, state, initial, unreadable: None };
        s.skip_unreadable()?;
        Ok(s)
    }

    /// After a return to an older release, the latest configuration may have
    /// parts that it does not know. Then the newest one it can read counts.
    fn skip_unreadable(&mut self) -> Result<()> {
        if self.candidate().is_err() && self.candidate_path().exists() {
            fs::rename(self.candidate_path(), self.dir.join("candidate.unreadable.json"))?;
        }
        let wanted = self.state.running;
        if wanted == 0 || self.version(wanted).is_ok() {
            return Ok(());
        }
        if let Some(n) = (1..wanted).rev().find(|n| self.version(*n).is_ok()) {
            self.save_state(State { running: n, pending: None, ..self.state })?;
            self.unreadable = Some(wanted);
        }
        Ok(())
    }

    /// The version that was skipped at the start, because this release cannot
    /// read it.
    pub fn unreadable(&self) -> Option<u32> {
        self.unreadable
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Applies the running version. An unconfirmed commit is undone at once,
    /// since it may be the reason for the restart.
    pub fn boot(&mut self) -> Result<()> {
        if self.state.pending.is_some() {
            return self.undo_pending();
        }
        if self.state.running == 0 {
            return Ok(());
        }
        let v = self.version(self.state.running)?;
        self.system.apply(&v.config).map_err(Error::Apply)
    }

    pub fn refresh(&mut self, now: u64) -> Result<()> {
        self.system.refresh(now).map_err(Error::Apply)
    }

    /// Undoes a commit whose time has run out. Call this regularly.
    pub fn tick(&mut self, now: u64) -> Result<()> {
        match self.state.pending {
            Some(p) if now >= p.until => self.undo_pending(),
            _ => Ok(()),
        }
    }

    fn undo_pending(&mut self) -> Result<()> {
        let Some(p) = self.state.pending else { return Ok(()) };
        let v = self.version(p.previous)?;
        self.system.apply(&v.config).map_err(Error::Apply)?;
        self.save_state(State { running: p.previous, pending: None, ..self.state })
    }

    pub fn running(&self) -> Result<Config> {
        match self.state.running {
            0 => Ok(self.initial.clone()),
            n => Ok(self.version(n)?.config),
        }
    }

    /// The edited configuration, or the running one without edits.
    pub fn candidate(&self) -> Result<Config> {
        match read(&self.candidate_path())? {
            Some(c) => Ok(c),
            None => self.running(),
        }
    }

    /// Saves edits. References may still be broken; [`Store::commit`] checks.
    pub fn set_candidate(&mut self, c: &Config) -> Result<()> {
        Ok(write(&self.candidate_path(), c)?)
    }

    pub fn discard(&mut self) -> Result<()> {
        match fs::remove_file(self.candidate_path()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Makes an old version the candidate.
    pub fn load(&mut self, number: u32) -> Result<()> {
        let v = self.version(number)?;
        self.set_candidate(&v.config)
    }

    /// Applies the candidate as a new version and returns its number.
    pub fn commit(&mut self, author: &str, comment: &str, now: u64, undo_after: Option<Duration>) -> Result<u32> {
        let before = self.state;
        if before.pending.is_some() {
            return Err(Error::Conflict("the last commit is still waiting for confirmation"));
        }
        if undo_after.is_some() && before.running == 0 {
            return Err(Error::Conflict("the first commit has no version to return to"));
        }
        let config = self.candidate()?;
        let problems = config.problems();
        if !problems.is_empty() {
            return Err(Error::Invalid(problems));
        }
        self.system.check(&config).map_err(Error::Apply)?;

        let number = before.last + 1;
        let meta = Meta { number, time: now, author: author.into(), comment: comment.into() };
        let v = Version { meta, config };
        write(&self.version_path(number), &v)?;
        let pending = undo_after.map(|d| Pending { previous: before.running, until: now + d.as_secs() });
        let after = State { running: number, last: number, pending };

        // With a time limit the state is saved first, so a machine that hangs
        // while applying returns to the old version. Without one it is saved
        // last, so a failed commit never counts as running.
        let result = if pending.is_some() {
            self.save_state(after).and_then(|()| self.system.apply(&v.config).map_err(Error::Apply))
        } else {
            self.system.apply(&v.config).map_err(Error::Apply).and_then(|()| self.save_state(after))
        };
        if let Err(e) = result {
            return Err(self.restore(before, number, e));
        }
        self.discard()?;
        Ok(number)
    }

    /// Returns to the state before a failed commit. The candidate stays.
    fn restore(&mut self, before: State, failed: u32, cause: Error) -> Error {
        let mut text = cause.to_string();
        if before.running != 0 {
            let back = self.version(before.running).and_then(|v| self.system.apply(&v.config).map_err(Error::Apply));
            if let Err(e) = back {
                text += &format!("\nreturning to version {} also failed: {e}", before.running);
            }
        }
        // The version file goes last: the state on disk may still refer to it.
        let cleaned = self.save_state(before).and_then(|()| Ok(fs::remove_file(self.version_path(failed))?));
        if let Err(e) = cleaned {
            text += &format!("\ncleaning up also failed: {e}");
        }
        Error::Apply(text)
    }

    /// Keeps a commit that had a time limit.
    pub fn confirm(&mut self) -> Result<()> {
        if self.state.pending.is_none() {
            return Err(Error::Conflict("no commit is waiting for confirmation"));
        }
        self.save_state(State { pending: None, ..self.state })
    }

    pub fn version(&self, number: u32) -> Result<Version> {
        read(&self.version_path(number))?.ok_or(Error::NoSuchVersion(number))
    }

    /// All versions, newest first.
    pub fn history(&self) -> Result<Vec<Meta>> {
        let mut out = Vec::new();
        for n in (1..=self.state.last).rev() {
            out.extend(read::<Meta>(&self.version_path(n))?);
        }
        Ok(out)
    }

    fn save_state(&mut self, s: State) -> Result<()> {
        write(&self.dir.join("state.json"), &s)?;
        self.state = s;
        Ok(())
    }

    fn candidate_path(&self) -> PathBuf {
        self.dir.join("candidate.json")
    }

    fn version_path(&self, n: u32) -> PathBuf {
        self.dir.join("versions").join(format!("{n}.json"))
    }
}

fn read<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| io::Error::other(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Replaces a file in one step and waits until it is on disk.
fn write<T: Serialize>(path: &Path, v: &T) -> io::Result<()> {
    let tmp = path.with_extension("new");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(v)?)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    match path.parent() {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    /// Records what was applied and fails for the host name `bad`.
    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<Vec<String>>>);

    impl Fake {
        fn last(&self) -> String {
            self.0.borrow().last().cloned().unwrap_or_default()
        }
    }

    impl Apply for Fake {
        fn check(&mut self, _: &Config) -> Result<(), String> {
            Ok(())
        }
        fn apply(&mut self, c: &Config) -> Result<(), String> {
            self.0.borrow_mut().push(c.hostname.to_string());
            if c.hostname.to_string() == "bad" { Err("broken".into()) } else { Ok(()) }
        }
    }

    fn host(name: &str) -> Config {
        Config::empty(name.parse().unwrap())
    }

    const MINUTE: Option<Duration> = Some(Duration::from_secs(60));

    /// A store with version 1, "one", in effect.
    fn setup() -> (tempfile::TempDir, Fake, Store<Fake>) {
        let (dir, fake) = (tempfile::tempdir().unwrap(), Fake::default());
        let mut s = Store::open(dir.path(), fake.clone(), host("initial")).unwrap();
        s.set_candidate(&host("one")).unwrap();
        assert_eq!(s.commit("admin", "first", 100, None).unwrap(), 1);
        (dir, fake, s)
    }

    #[test]
    fn older_release_skips_what_it_cannot_read() {
        let d = tempfile::tempdir().unwrap();
        let initial = || Config::empty("a".parse().unwrap());
        let open = || Store::open(d.path(), Fake::default(), initial()).unwrap();
        let mut s = open();
        for _ in 0..3 {
            s.commit("root", "", 0, None).unwrap();
        }
        let future = |file: &str| {
            let path = d.path().join(file);
            let text = fs::read_to_string(&path).unwrap().replace("\"hostname\"", "\"from_the_future\": 1, \"hostname\"");
            fs::write(path, text).unwrap();
        };
        s.set_candidate(&initial()).unwrap();
        for f in ["versions/3.json", "versions/2.json", "candidate.json"] {
            future(f);
        }
        let mut s = open();
        assert_eq!((s.state().running, s.unreadable()), (1, Some(3)));
        assert_eq!(s.candidate().unwrap(), initial());
        assert!(d.path().join("candidate.unreadable.json").exists());
        assert_eq!(s.commit("root", "", 0, None).unwrap(), 4, "numbers are never used twice");
        assert_eq!(open().unreadable(), None);
    }

    #[test]
    fn commit_and_return_to_old_version() {
        let (dir, fake, mut s) = setup();
        s.set_candidate(&host("two")).unwrap();
        assert_eq!(s.commit("admin", "second", 200, None).unwrap(), 2);
        s.load(1).unwrap();
        assert_eq!(fake.last(), "two", "loading must not apply");
        assert_eq!(s.commit("admin", "back", 300, None).unwrap(), 3);
        assert_eq!(fake.last(), "one");
        let s = Store::open(dir.path(), fake, host("initial")).unwrap();
        let h = s.history().unwrap();
        assert_eq!(h.iter().map(|m| m.comment.as_str()).collect::<Vec<_>>(), ["back", "second", "first"]);
        assert!(matches!(s.version(9), Err(Error::NoSuchVersion(9))));
    }

    #[test]
    fn invalid_candidate_is_never_applied() {
        let (_d, fake, mut s) = setup();
        let mut c = host("two");
        c.dhcp = serde_json::from_str(r#"[{"interface": "eth9"}]"#).unwrap();
        s.set_candidate(&c).unwrap();
        assert!(matches!(s.commit("admin", "", 200, None), Err(Error::Invalid(_))));
        assert_eq!(fake.last(), "one");
    }

    #[test]
    fn failed_apply_restores_and_keeps_edits() {
        for limit in [None, MINUTE] {
            let (_d, fake, mut s) = setup();
            let before = s.state();
            s.set_candidate(&host("bad")).unwrap();
            assert!(matches!(s.commit("admin", "", 200, limit), Err(Error::Apply(_))));
            assert_eq!((fake.last().as_str(), s.state()), ("one", before));
            assert_eq!(s.candidate().unwrap(), host("bad"));
            assert_eq!(s.history().unwrap().len(), 1);
            s.set_candidate(&host("two")).unwrap();
            assert_eq!(s.commit("admin", "", 300, None).unwrap(), 2);
        }
    }

    #[test]
    fn unconfirmed_commit_is_undone_in_time() {
        let (_d, fake, mut s) = setup();
        s.set_candidate(&host("two")).unwrap();
        s.commit("admin", "", 200, MINUTE).unwrap();
        s.set_candidate(&host("three")).unwrap();
        assert!(matches!(s.commit("admin", "", 210, None), Err(Error::Conflict(_))));
        s.tick(259).unwrap();
        assert_eq!(fake.last(), "two");
        s.tick(260).unwrap();
        assert_eq!((fake.last().as_str(), s.state().running), ("one", 1));
        assert_eq!(s.commit("admin", "", 300, None).unwrap(), 3, "numbers are never reused");
    }

    #[test]
    fn confirmed_commit_stays() {
        let (_d, fake, mut s) = setup();
        s.set_candidate(&host("two")).unwrap();
        s.commit("admin", "", 200, MINUTE).unwrap();
        s.confirm().unwrap();
        s.tick(1000).unwrap();
        assert_eq!((fake.last().as_str(), s.state().running), ("two", 2));
        assert!(matches!(s.confirm(), Err(Error::Conflict(_))));
    }

    #[test]
    fn restart_undoes_unconfirmed_commit() {
        let (dir, fake, mut s) = setup();
        s.set_candidate(&host("two")).unwrap();
        s.commit("admin", "", 200, MINUTE).unwrap();
        let mut s = Store::open(dir.path(), fake.clone(), host("initial")).unwrap();
        s.boot().unwrap();
        assert_eq!((fake.last().as_str(), s.state().running), ("one", 1));
    }
}
