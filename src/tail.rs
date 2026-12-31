//! Reads a log that another program writes, and has it replaced when it gets
//! too large. Where reading stopped is kept in the database of the entries.

use rusqlite::{Connection, OptionalExtension};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

/// The file is replaced when it gets larger.
const MAX_FILE: u64 = 50 << 20;
/// How much is read at once.
const CHUNK: u64 = 4 << 20;

/// Part of every database with entries of such a log.
pub const TABLE: &str =
    "CREATE TABLE IF NOT EXISTS position (one INTEGER PRIMARY KEY CHECK (one = 1), inode INTEGER NOT NULL, at INTEGER NOT NULL) STRICT;";

/// File and place after some lines. Save it together with their entries.
#[derive(Clone, Copy)]
pub struct Position(u64, u64);

impl Position {
    pub fn save(self, db: &Connection) -> rusqlite::Result<()> {
        db.execute("INSERT OR REPLACE INTO position VALUES (1, ?1, ?2)", [self.0, self.1]).map(drop)
    }
}

pub struct Tail {
    path: PathBuf,
    /// The file being read, also after it was renamed.
    file: Option<(File, u64)>,
}

impl Tail {
    pub fn new(path: &Path) -> Self {
        Tail { path: path.into(), file: None }
    }

    /// Opens the file where reading stopped before a restart.
    fn follow(&mut self, db: &Connection) -> io::Result<()> {
        if self.file.is_none() {
            let mut f = match File::open(&self.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                f => f?,
            };
            let m = f.metadata()?;
            let known = db.query_row("SELECT at FROM position WHERE inode = ?1", [m.ino()], |r| r.get::<_, u64>(0)).optional();
            let at = known.map_err(io::Error::other)?.filter(|at| *at <= m.len()).unwrap_or(0);
            f.seek(SeekFrom::Start(at))?;
            self.file = Some((f, at));
        }
        Ok(())
    }

    /// The next complete lines. `None` when there are none.
    pub fn read(&mut self, db: &Connection) -> io::Result<Option<(String, Position)>> {
        self.follow(db)?;
        let Some((f, at)) = &mut self.file else { return Ok(None) };
        let mut b = Vec::new();
        f.by_ref().take(CHUNK).read_to_end(&mut b)?;
        // The last line may not be complete yet. One that never ends is skipped.
        let end = match b.iter().rposition(|c| *c == b'\n') {
            Some(n) => n + 1,
            None if b.len() as u64 == CHUNK => b.len(),
            None => 0,
        };
        *at += end as u64;
        f.seek(SeekFrom::Start(*at))?;
        if end == 0 {
            return Ok(None);
        }
        Ok(Some((String::from_utf8_lossy(&b[..end]).into_owned(), Position(f.metadata()?.ino(), *at))))
    }

    /// Call it after the last line. Renames a file that is too large and has the
    /// service open a new one. Returns whether the old one must be read again,
    /// before [`Tail::next`].
    pub fn replace(&mut self, service: &str, signal: &str) -> io::Result<bool> {
        if self.file.as_ref().is_none_or(|(_, at)| *at <= MAX_FILE) {
            // It may be another file now, if someone else replaced it.
            let ino = |m: io::Result<std::fs::Metadata>| m.ok().map(|m| m.ino());
            let same = |(f, _): &(File, u64)| ino(f.metadata()) == ino(std::fs::metadata(&self.path));
            if self.file.as_ref().is_some_and(|f| !same(f)) && self.path.exists() {
                self.file = None;
            }
            return Ok(false);
        }
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        std::fs::rename(&self.path, old)?;
        // When the service does not run, its next start makes the file.
        let _ = Command::new("systemctl").args(["kill", "-s", signal, service]).output();
        thread::sleep(Duration::from_secs(1));
        Ok(true)
    }

    /// Goes on with the new file.
    pub fn next(&mut self) {
        self.file = None;
    }
}
