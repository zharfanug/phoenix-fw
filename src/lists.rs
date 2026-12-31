//! Address lists that others publish, such as lists of attackers or of the
//! networks of a country. They are fetched every hour and kept on disk, so
//! they work right after a start and while the source is away.

use crate::{
    model::{AddressValue, Cidr, Config, Id, Range, merge_ranges},
    store::now,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

pub const DIR: &str = "/var/lib/phoenix/lists";
const AGAIN: u64 = 3600;
pub const RETRY: u64 = 300;
/// A list that is older does not protect any more.
const OLD: u64 = 86400;
const MAX_BYTES: u64 = 16 << 20;
const MAX_RANGES: usize = 100_000;

/// Counts changes on disk.
static CHANGES: AtomicU64 = AtomicU64::new(1);

pub fn changes() -> u64 {
    CHANGES.load(Relaxed)
}

/// What happened when a list was last asked for.
#[derive(Clone, Debug, Default)]
pub struct Attempt {
    /// What was asked for.
    pub url: String,
    pub next: u64,
    pub error: Option<String>,
}

pub type Attempts = HashMap<Id, Attempt>;

#[derive(Debug, Serialize)]
pub struct Status {
    pub id: Id,
    pub name: String,
    pub url: String,
    pub entries: usize,
    /// When it was fetched, 0 if never.
    pub updated: u64,
    pub error: Option<String>,
}

fn objects(c: &Config) -> impl Iterator<Item = (&Id, String, String)> {
    c.addresses.iter().filter_map(|a| match &a.value {
        AddressValue::List(url) => Some((&a.id, a.name.to_string(), url.to_string())),
        _ => None,
    })
}

/// Time and address in the first line of a file.
fn head(text: &str) -> Option<(u64, &str)> {
    let (time, url) = text.lines().next()?.strip_prefix("# ")?.split_once(' ')?;
    Some((time.parse().ok()?, url))
}

fn first_line(path: &Path) -> Option<String> {
    let mut start = String::new();
    fs::File::open(path).ok()?.take(2000).read_to_string(&mut start).ok()?;
    Some(start.lines().next()?.to_string())
}

fn fetched(dir: &Path, id: &Id, url: &str) -> u64 {
    let line = first_line(&dir.join(id.to_string()));
    line.as_deref().and_then(head).filter(|(_, u)| *u == url).map_or(0, |(time, _)| time)
}

/// The content of every list in the configuration. Empty if it was not fetched
/// from there yet.
pub fn read(c: &Config, dir: &Path) -> HashMap<Id, Vec<Range>> {
    let content = |id: &Id, url: &str| {
        let text = fs::read_to_string(dir.join(id.to_string())).ok()?;
        head(&text).filter(|(_, u)| *u == url)?;
        Some(text.lines().skip(1).filter_map(|l| l.parse().ok()).collect())
    };
    objects(c).map(|(id, _, url)| (id.clone(), content(id, &url).unwrap_or_default())).collect()
}

/// Takes the first word of each line. Most lists have comments and more columns.
fn parse(text: &str) -> Result<Vec<Range>, String> {
    let mut all = Vec::new();
    for line in text.lines() {
        let word = line.split(['#', ';', ',', ' ', '\t', '\r']).next().unwrap_or_default().trim_matches('"');
        let r = match word.parse::<Range>() {
            Ok(r) => r,
            Err(_) if word.contains('/') => match word.parse::<Cidr>() {
                Ok(c) => c.range(),
                Err(_) => continue,
            },
            Err(_) => match word.parse() {
                Ok(a) => Range { first: a, last: a },
                Err(_) => continue,
            },
        };
        // One wrong line must not cover a large part of the Internet.
        if r.last.to_bits() - r.first.to_bits() < 1 << 24 {
            all.push(r);
        }
    }
    let all = merge_ranges(all);
    match all.len() {
        0 => Err("there are no IPv4 addresses in it".into()),
        n if n > MAX_RANGES => Err(format!("it has {n} entries, more than {MAX_RANGES}")),
        _ => Ok(all),
    }
}

pub fn download(url: &str, max: u64) -> Result<Vec<u8>, String> {
    // Not as root, since anyone can be at the other end.
    let mut child = Command::new("runuser")
        .args(["-u", "nobody", "--", "curl", "-q", "-sSfL", "--globoff", "--proto", "=http,https", "--max-redirs", "3"])
        .args(["--connect-timeout", "10", "--max-time", "120", "--user-agent", "phoenix-fw", "--url", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl: {e}"))?;
    let mut body = Vec::new();
    let read = child.stdout.take().map(|o| o.take(max + 1).read_to_end(&mut body));
    if body.len() as u64 > max {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("it is larger than {} MB", max >> 20));
    }
    let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stderr);
        return Err(text.lines().next().unwrap_or("curl failed").trim().to_string());
    }
    if let Some(Err(e)) = read {
        return Err(e.to_string());
    }
    Ok(body)
}

/// Replaces a file in one step. Services may read it if they can enter its directory.
pub fn write(path: &Path, text: &str) -> io::Result<()> {
    path.parent().map_or(Ok(()), fs::create_dir_all)?;
    let new = path.with_extension("new");
    fs::write(&new, text)?;
    fs::set_permissions(&new, fs::Permissions::from_mode(0o644))?;
    fs::rename(new, path)
}

fn save(dir: &Path, id: &Id, text: &str) -> io::Result<()> {
    write(&dir.join(id.to_string()), text)?;
    CHANGES.fetch_add(1, Relaxed);
    Ok(())
}

/// The next list to fetch.
pub fn due(c: &Config, dir: &Path, attempts: &mut Attempts, now: u64) -> Option<(Id, String)> {
    attempts.retain(|id, a| objects(c).any(|(i, _, url)| i == id && url == a.url));
    for (id, _, url) in objects(c) {
        let a =
            attempts.entry(id.clone()).or_insert_with(|| Attempt { next: fetched(dir, id, &url) + AGAIN, url: url.clone(), error: None });
        if a.next <= now {
            // Also if this one gets stuck.
            a.next = now + RETRY;
            return Some((id.clone(), url));
        }
    }
    None
}

/// Fetches one list. A failure leaves the old content.
pub fn fetch(dir: &Path, id: &Id, url: &str) -> Attempt {
    let get = || {
        let all = parse(&String::from_utf8_lossy(&download(url, MAX_BYTES)?))?;
        let lines: Vec<_> = all.iter().map(ToString::to_string).collect();
        save(dir, id, &format!("# {} {url}\n{}\n", now(), lines.join("\n"))).map_err(|e| e.to_string())
    };
    let error = get().err();
    Attempt { url: url.into(), next: now() + if error.is_some() { RETRY } else { AGAIN }, error }
}

/// Removes files of lists that are gone.
pub fn clean(c: &Config, dir: &Path) {
    for f in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = f.file_name();
        if !objects(c).any(|(id, ..)| *id.to_string() == *name) {
            let _ = fs::remove_file(f.path());
        }
    }
}

pub fn status(c: &Config, dir: &Path, attempts: &Attempts) -> Vec<Status> {
    let mut content = read(c, dir);
    objects(c)
        .map(|(id, name, url)| Status {
            id: id.clone(),
            name,
            entries: content.remove(id).unwrap_or_default().len(),
            updated: fetched(dir, id, &url),
            error: attempts.get(id).filter(|a| a.url == url).and_then(|a| a.error.clone()),
            url,
        })
        .collect()
}

/// Lists that are missing or too old, for the alerts.
pub fn troubles(c: &Config, dir: &Path, attempts: &Attempts, now: u64) -> Vec<String> {
    let failed = |id: &Id| attempts.get(id).is_some_and(|a| a.error.is_some());
    let old = objects(c).filter(|(id, _, url)| failed(id) && fetched(dir, id, url) + OLD < now);
    old.map(|(_, name, _)| format!("address list {name} cannot be fetched")).collect()
}

/// Changes whenever a list was fetched.
pub fn hash(dir: &Path) -> String {
    let mut all: Vec<_> = files(dir).into_iter().filter_map(|n| Some(format!("{n} {}", first_line(&dir.join(&n))?))).collect();
    all.sort();
    Sha256::digest(all.join("\n")).iter().map(|b| format!("{b:02x}")).collect()
}

fn files(dir: &Path) -> Vec<String> {
    let all = fs::read_dir(dir).into_iter().flatten().flatten();
    all.filter_map(|f| f.file_name().into_string().ok()).filter(|n| n.parse::<Id>().is_ok()).collect()
}

/// Everything, for the other firewall of a pair.
pub fn export(dir: &Path) -> Vec<(Id, String)> {
    files(dir).into_iter().filter_map(|n| Some((n.parse().ok()?, fs::read_to_string(dir.join(&n)).ok()?))).collect()
}

pub fn import(dir: &Path, all: &[(Id, String)]) -> io::Result<()> {
    for name in files(dir).iter().filter(|n| !all.iter().any(|(id, _)| id.to_string() == **n)) {
        fs::remove_file(dir.join(name))?;
    }
    all.iter().try_for_each(|(id, text)| save(dir, id, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formats() {
        let text = "; Spamhaus\n192.0.2.0/25 ; SBL1\n192.0.2.128/25\n# more\n198.51.100.7\t3\r\n\"203.0.113.1\",x\n10.0.0.5-10.0.0.9\n0.0.0.0/0\n2001:db8::/32\nword\n";
        let all: Vec<_> = parse(text).unwrap().iter().map(ToString::to_string).collect();
        assert_eq!(all, ["10.0.0.5-10.0.0.9", "192.0.2.0-192.0.2.255", "198.51.100.7-198.51.100.7", "203.0.113.1-203.0.113.1"]);
        assert!(parse("<html>not found</html>").is_err() && parse("0.0.0.0/0").is_err());
    }

    #[test]
    fn keeps_what_it_has() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let config = |url: &str| -> Config {
            serde_json::from_value(json!({"hostname": "fw", "addresses": [{"id": "bad", "name": "Bad", "type": "list", "value": url}]}))
                .unwrap()
        };
        let (c, id): (_, Id) = (config("https://example.com/list?a=1&b=2"), "bad".parse().unwrap());
        assert_eq!(serde_json::to_value(&c).unwrap()["addresses"][0]["value"], "https://example.com/list?a=1&b=2");
        let mut attempts = Attempts::new();
        assert!(due(&c, dir, &mut attempts, 5000).is_some() && due(&c, dir, &mut attempts, 5001).is_none());
        assert_eq!(read(&c, dir)[&id], []);

        save(dir, &id, "# 5000 https://example.com/list?a=1&b=2\n192.0.2.1-192.0.2.9\n").unwrap();
        attempts.clear();
        assert!(due(&c, dir, &mut attempts, 8599).is_none() && due(&c, dir, &mut attempts, 8600).is_some());
        assert_eq!(read(&c, dir)[&id].len(), 1);
        attempts.get_mut(&id).unwrap().error = Some("gone".into());
        assert_eq!(status(&c, dir, &attempts)[0].error.as_deref(), Some("gone"));
        assert!(troubles(&c, dir, &attempts, 9000).is_empty() && troubles(&c, dir, &attempts, 5000 + OLD + 1).len() == 1);

        // The other firewall gets the same.
        let other = tempfile::tempdir().unwrap();
        save(other.path(), &"old".parse().unwrap(), "# 1 x\n").unwrap();
        import(other.path(), &export(dir)).unwrap();
        assert_eq!((hash(other.path()), read(&c, other.path())), (hash(dir), read(&c, dir)));

        // Another source starts from nothing.
        let c = config("https://example.com/other");
        assert_eq!(read(&c, dir)[&id], []);
        assert!(due(&c, dir, &mut attempts, 5001).is_some());
        clean(&serde_json::from_value(json!({"hostname": "fw"})).unwrap(), dir);
        assert!(files(dir).is_empty());
    }
}
