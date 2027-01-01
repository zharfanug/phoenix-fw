//! Connects what was found in packets with the rules.
//!
//! Rules ask about applications and categories. Each combination of answers
//! that can occur has a number, the class. The kernel gets the class of a
//! session as mark of a packet, and each rule lists the classes it matches.

use super::{CATALOG, UNCATEGORIZED, detect::Found, parents};
use crate::model::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Everything the rules can ask about a session.
#[derive(Clone, Debug, PartialEq)]
pub struct Known {
    /// The protocol, and the service if the host is a known one.
    pub protocol: String,
    pub service: Option<String>,
    pub categories: BTreeSet<String>,
}

/// What one rule asks: applications and categories.
type Condition = (Match, Match);

pub struct Classes {
    conditions: Vec<Condition>,
    /// The conditions that hold, by index, with the class.
    numbers: BTreeMap<Vec<bool>, u32>,
    /// Marks of different rule sets differ in the upper half, so a packet that
    /// was looked at during a commit matches nothing by accident.
    base: u32,
    own: HashMap<String, BTreeSet<String>>,
    /// Applications of the configuration, by domain.
    apps: HashMap<String, Service>,
}

#[derive(Clone)]
struct Service {
    id: String,
    category: Option<String>,
}

fn is_web(protocol: &str) -> bool {
    ["ssl", "http", "http_proxy", "quic"].contains(&protocol)
}

impl Classes {
    pub fn new(c: &Config) -> Self {
        let mut own: HashMap<String, BTreeSet<String>> = HashMap::new();
        for u in &c.url_categories {
            for d in &u.domains {
                own.entry(d.to_string().to_ascii_lowercase()).or_default().insert(u.id.to_string());
            }
        }
        let mut apps = HashMap::new();
        for a in &c.applications {
            let service = Service { id: a.id.to_string(), category: a.category.as_ref().map(Id::to_string) };
            apps.extend(a.domains.iter().map(|d| (d.to_string().to_ascii_lowercase(), service.clone())));
        }
        let mut conditions: Vec<Condition> = Vec::new();
        for r in c.policy.iter().filter(|r| !r.disabled && r.looks_inside()) {
            let new = (r.apps.clone(), r.categories.clone());
            if !conditions.contains(&new) {
                conditions.push(new);
            }
        }
        let mut out = Classes { conditions, numbers: BTreeMap::new(), base: 0, own, apps };
        let mut all: BTreeSet<Vec<bool>> = BTreeSet::new();
        let hosts: HashSet<&str> = (CATALOG.apps.iter().flat_map(|a| a.domains.iter().copied()))
            .chain(out.own.keys().chain(out.apps.keys()).map(String::as_str))
            .collect();
        for p in CATALOG.apps.iter().filter(|a| a.category.is_none()) {
            all.insert(out.holds(&out.known(p.id, None)));
            if is_web(p.id) {
                all.extend(hosts.iter().map(|h| out.holds(&out.known(p.id, Some(h)))));
            }
        }
        let hash = Sha256::digest(format!("{:?} {all:?}", out.conditions));
        // Never 0, which stands for "not looked at".
        out.base = (u32::from(hash[0]) << 8 | u32::from(hash[1]) | 1) << 16;
        out.numbers = all.into_iter().zip(out.base + 1..).collect();
        out
    }

    pub fn known(&self, protocol: &str, host: Option<&str>) -> Known {
        let host = host.unwrap_or_default();
        let service = self.service(host);
        let mut categories: BTreeSet<String> = service.iter().filter_map(|s| s.category.clone()).collect();
        for d in parents(host) {
            categories.extend(self.own.get(d).into_iter().flatten().cloned());
        }
        if categories.is_empty() && is_web(protocol) {
            categories.insert(UNCATEGORIZED.into());
        }
        Known { protocol: protocol.into(), service: service.map(|s| s.id), categories }
    }

    /// The longest name decides. With the same one, the configuration does.
    fn service(&self, host: &str) -> Option<Service> {
        parents(host).find_map(|d| {
            let built_in = || CATALOG.exactly(d).map(|a| Service { id: a.id.into(), category: a.category.map(Into::into) });
            self.apps.get(d).cloned().or_else(built_in)
        })
    }

    /// What the log calls a session: the service, or else the protocol.
    pub fn name(&self, f: &Found) -> String {
        f.host.as_deref().and_then(|h| self.service(h)).map_or_else(|| f.protocol.into(), |s| s.id)
    }

    fn holds(&self, k: &Known) -> Vec<bool> {
        self.conditions.iter().map(|c| matches(c, k)).collect()
    }

    /// The mark for a session. 0 if there is none, which cannot happen.
    pub fn mark(&self, f: &Found) -> u32 {
        self.numbers.get(&self.holds(&self.known(f.protocol, f.host.as_deref()))).copied().unwrap_or(0)
    }

    /// The marks with which a rule matches.
    pub fn of(&self, r: &Rule) -> Vec<u32> {
        let Some(n) = self.conditions.iter().position(|(a, c)| *a == r.apps && *c == r.categories) else { return vec![] };
        self.numbers.iter().filter(|(holds, _)| holds[n]).map(|(_, mark)| *mark).collect()
    }

    /// First and last mark.
    pub fn range(&self) -> (u32, u32) {
        let n = u32::try_from(self.numbers.len()).unwrap_or(u32::MAX);
        (self.base + 1, self.base.saturating_add(n))
    }
}

fn matches((apps, categories): &Condition, k: &Known) -> bool {
    let one_of = |m: &Match, is: &dyn Fn(&str) -> bool| *m == Match::Any || m.ids().iter().any(|id| is(&id.to_string()));
    one_of(apps, &|id| id == k.protocol || k.service.as_deref() == Some(id)) && one_of(categories, &|id| k.categories.contains(id))
}

impl Known {
    pub fn meets(&self, r: &Rule) -> bool {
        matches(&(r.apps.clone(), r.categories.clone()), self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn config(rules: &[(Value, Value)]) -> Config {
        let any = json!(["any"]);
        let policy: Vec<_> = rules
            .iter()
            .enumerate()
            .map(|(n, (apps, categories))| {
                json!({"id": format!("r{n}"), "name": format!("r{n}"), "from": any, "to": any, "source": any, "destination": any,
                    "services": any, "apps": apps, "categories": categories, "action": "allow"})
            })
            .collect();
        serde_json::from_value(json!({
            "hostname": "fw", "policy": policy,
            "url_categories": [{"id": "work", "name": "Work", "domains": ["example.com", "docs.google.com"]}]
        }))
        .unwrap()
    }

    #[test]
    fn rules_get_their_sessions() {
        let any = json!(["any"]);
        let c = config(&[
            (json!(["youtube"]), any.clone()),
            (json!(["ssl", "ssh"]), json!(["any"])),
            (any.clone(), json!(["work"])),
            (json!(["quic"]), json!(["streaming", "uncategorized"])),
            (any.clone(), any),
        ]);
        let classes = Classes::new(&c);
        let hits = |protocol, host: &str| {
            let mark = classes.mark(&Found { protocol, host: (!host.is_empty()).then(|| host.into()) });
            let (first, last) = classes.range();
            assert!((first..=last).contains(&mark), "{protocol} {host}");
            (0..5).filter(|n| classes.of(&c.policy[*n]).contains(&mark)).collect::<Vec<_>>()
        };
        assert_eq!(hits("ssl", "www.youtube.com"), [0, 1]);
        assert_eq!(hits("quic", "www.youtube.com"), [0, 3]);
        assert_eq!(hits("quic", "unheard.example.org"), [3]);
        assert_eq!(hits("quic", "shop.example.com"), [2]);
        assert_eq!(hits("ssl", "docs.google.com"), [1, 2]);
        assert_eq!(hits("http", ""), Vec::<usize>::new());
        assert_eq!(hits("ssh", ""), [1]);
        assert_eq!(hits("unknown_tcp", ""), Vec::<usize>::new());
    }

    #[test]
    fn own_applications() {
        let any = || json!(["any"]);
        let mut c = serde_json::to_value(config(&[
            (json!(["erp"]), any()),
            (any(), json!(["games"])),
            (json!(["google"]), any()),
            (json!(["plain"]), json!(["uncategorized"])),
        ]))
        .unwrap();
        c["applications"] = json!([
            {"id": "erp", "name": "ERP", "category": "games", "domains": ["ERP.example.net", "sheets.google.com"]},
            {"id": "plain", "name": "Plain", "domains": ["plain.example.net"]}
        ]);
        let c: Config = serde_json::from_value(c).unwrap();
        let classes = Classes::new(&c);
        let found = |host: &str| Found { protocol: "ssl", host: Some(host.into()) };
        let hits = |host: &str| (0..4).filter(|n| classes.of(&c.policy[*n]).contains(&classes.mark(&found(host)))).collect::<Vec<_>>();
        assert_eq!(hits("www.erp.example.net"), [0, 1]);
        assert_eq!(hits("sheets.google.com"), [0, 1], "longer than google.com");
        assert_eq!(hits("www.google.com"), [2]);
        assert_eq!(hits("plain.example.net"), [3]);
        assert_eq!(hits("example.net"), Vec::<usize>::new());
        let name = |host| classes.name(&found(host));
        assert_eq!([name("erp.example.net"), name("www.youtube.com"), name("example.net")], ["erp", "youtube", "ssl"]);
    }

    #[test]
    fn marks_change_with_the_rules() {
        let any = || json!(["any"]);
        let mark = |c: &Config| Classes::new(c).range().0;
        let one = config(&[(json!(["youtube"]), any())]);
        let mut renamed = one.clone();
        renamed.hostname = "other".parse().unwrap();
        assert_eq!(mark(&one), mark(&renamed));
        assert_ne!(mark(&one), mark(&config(&[(json!(["netflix"]), any())])));
        assert!(mark(&one) > 0xffff);
    }
}
