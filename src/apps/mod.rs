//! App-ID: names the application of a session by its first packets.
//!
//! The rules stay in the kernel. They send the first packets of a session here,
//! and get back which class it belongs to ([`Classes`]).

mod classes;
mod detect;
mod queue;
mod quic;

pub use classes::{Classes, Known};
pub use detect::{Found, Stream};
use detect::{Key, key};
pub use queue::{Report, run};

use serde::Serialize;
use std::{collections::HashMap, sync::LazyLock};

/// Queues of the kernel: packets from the client, and the answers.
pub const FROM_CLIENT: u16 = 10;
pub const FROM_SERVER: u16 = 11;

/// The category of web sites that are in no other one.
pub const UNCATEGORIZED: &str = "uncategorized";

#[derive(Debug, Serialize)]
pub struct App {
    pub id: &'static str,
    pub name: &'static str,
    /// Missing for protocols.
    pub category: Option<&'static str>,
    /// With everything below them.
    pub domains: Vec<&'static str>,
}

pub struct Catalog {
    pub apps: Vec<App>,
    by_domain: HashMap<&'static str, usize>,
}

pub static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    let lines = include_str!("catalog.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#'));
    let apps: Vec<App> = lines
        .filter_map(|l| {
            let mut parts = l.split('|').map(str::trim);
            Some(App {
                id: parts.next()?,
                name: parts.next()?,
                category: parts.next(),
                domains: parts.next().unwrap_or_default().split_whitespace().collect(),
            })
        })
        .collect();
    let by_domain = apps.iter().enumerate().flat_map(|(n, a)| a.domains.iter().map(move |d| (*d, n))).collect();
    Catalog { apps, by_domain }
});

impl Catalog {
    pub fn app(&self, id: &str) -> Option<&App> {
        self.apps.iter().find(|a| a.id == id)
    }

    pub fn categories(&self) -> impl Iterator<Item = &'static str> {
        let mut all: Vec<_> = self.apps.iter().filter_map(|a| a.category).chain([UNCATEGORIZED]).collect();
        all.sort_unstable();
        all.dedup();
        all.into_iter()
    }

    /// The service that a host belongs to. The longest name decides.
    pub fn service(&self, host: &str) -> Option<&App> {
        parents(host).find_map(|d| self.by_domain.get(d)).map(|n| &self.apps[*n])
    }
}

/// `a.b.c`, `b.c`, `c`
fn parents(host: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(host), |h| h.split_once('.').map(|(_, rest)| rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_is_sound() {
        let (mut ids, mut domains) = (HashSet::new(), HashSet::new());
        for a in &CATALOG.apps {
            assert!(ids.insert(a.id), "{} twice", a.id);
            assert!(a.id.parse::<crate::model::Id>().is_ok(), "{}", a.id);
            assert_eq!(a.category.is_some(), !a.domains.is_empty(), "{}", a.id);
            for d in &a.domains {
                assert!(domains.insert(d), "{d} twice");
                assert!(d.parse::<crate::model::Domain>().is_ok() && d.contains('.'), "{d}");
            }
        }
        assert!(CATALOG.categories().all(|c| c.parse::<crate::model::Id>().is_ok() && !ids.contains(c)));
    }

    #[test]
    fn longest_name_decides() {
        let id = |h| CATALOG.service(h).map(|a| a.id);
        assert_eq!(id("drive.google.com"), Some("google_drive"));
        assert_eq!(id("www.google.com"), Some("google"));
        assert_eq!(id("rr1---sn-x.googlevideo.com"), Some("youtube"));
        assert_eq!(id("notyoutube.com"), None);
        assert_eq!(id("youtube.com.example.org"), None);
        assert_eq!(id(""), None);
    }
}
