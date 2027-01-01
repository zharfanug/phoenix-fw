//! Small value types. Each can only hold a valid value, so code that receives
//! one never has to check it again.

use base64::{Engine, prelude::BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use std::{fmt, net::Ipv4Addr, str::FromStr};

/// Implements serde through `FromStr` and `Display`.
macro_rules! string_type {
    ($t:ty) => {
        impl TryFrom<String> for $t {
            type Error = String;
            fn try_from(s: String) -> Result<Self, String> {
                s.parse()
            }
        }
        impl From<$t> for String {
            fn from(v: $t) -> String {
                v.to_string()
            }
        }
    };
}

macro_rules! checked_text {
    ($(#[$doc:meta])* $name:ident, $what:literal, $valid:expr) => {
        $(#[$doc])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                let valid: fn(&str) -> bool = $valid;
                if valid(s) { Ok(Self(s.into())) } else { Err(format!("{s:?} is not a valid {}", $what)) }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        string_type!($name);
    };
}

fn chars(s: &str, max: usize, extra: &str) -> bool {
    (1..=max).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

fn label(s: &str) -> bool {
    chars(s, 63, "-") && !s.starts_with('-') && !s.ends_with('-')
}

checked_text!(
    /// Permanent identity of an item. Rules refer to it, never to the name.
    Id,
    "id",
    |s| chars(s, 32, "_") && !s.starts_with('_') && s != "any" && !s.contains(|c: char| c.is_ascii_uppercase())
);
checked_text!(
    /// Name shown to people. It can change freely.
    Name,
    "name",
    |s| chars(s, 63, " ._-") && s.starts_with(|c: char| c.is_ascii_alphanumeric()) && !s.eq_ignore_ascii_case("any")
);
checked_text!(
    /// Name of a network adapter.
    Nic,
    "interface name",
    |s| chars(s, 15, "._-") && s.starts_with(|c: char| c.is_ascii_alphabetic()) && s != "lo"
);
checked_text!(
    /// Address of a web server, with an optional path.
    Url,
    "address, such as http://10.0.0.5:8080",
    |s| {
        let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else { return false };
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        s.len() <= 1024 && host.parse::<HostPort>().is_ok() && (path.is_empty() || path.parse::<UrlPath>().is_ok())
    }
);
checked_text!(
    /// Where a list is published.
    ListUrl,
    "web address, such as https://example.com/list.txt",
    |s| {
        let Some(rest) = s.strip_prefix("http://").or_else(|| s.strip_prefix("https://")) else { return false };
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        host.parse::<HostPort>().is_ok() && (path.is_empty() || chars(path, 1024, "/._~-?=&%+,:"))
    }
);
checked_text!(
    /// Start of the path of a web address.
    UrlPath,
    "path, such as /app",
    |s| s.starts_with('/') && chars(s, 512, "/._~-")
);
checked_text!(
    /// An address for mail.
    Email,
    "mail address",
    |s| s.split_once('@').is_some_and(|(user, host)| chars(user, 64, "._+-") && host.parse::<Domain>().is_ok())
);

impl Url {
    /// The host, and whether a path follows it.
    pub fn host(&self) -> (&str, bool) {
        let rest = self.0.split_once("//").map_or("", |(_, r)| r);
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        (host.split(':').next().unwrap_or_default(), !path.is_empty())
    }
}

checked_text!(HostName, "host name", label);
checked_text!(Domain, "domain name", |s| s.len() <= 253 && s.split('.').all(label));

checked_text!(
    /// Name of an entry in a directory, such as `cn=admins,dc=example,dc=com`.
    Dn,
    "distinguished name",
    |s| s.len() <= 1024 && !s.contains(char::is_control) && s.split(',').next().is_some_and(|p| p.find('=').is_some_and(|i| i > 0))
);
checked_text!(Attribute, "attribute name", |s| chars(s, 64, "-") && s.starts_with(|c: char| c.is_ascii_alphabetic()));

impl Dn {
    /// Directories ignore case, and spaces next to separators.
    pub fn same(&self, other: &Dn) -> bool {
        let plain = |d: &Dn| {
            let mut out = String::new();
            let mut after_comma = false;
            for c in d.0.to_lowercase().chars() {
                if c == ' ' && after_comma {
                    continue;
                }
                after_comma = c == ',' && !out.ends_with('\\');
                out.push(c);
            }
            out
        };
        plain(self) == plain(other)
    }
}

checked_text!(
    /// Public key of a WireGuard peer.
    PublicKey,
    "WireGuard public key",
    |s| s.len() == 44 && BASE64_STANDARD.decode(s).is_ok_and(|b| b.len() == 32)
);
checked_text!(
    /// Name of a WireGuard interface. The prefix keeps it apart from adapters.
    TunnelName,
    "tunnel name, such as wg0",
    |s| s.strip_prefix("wg").is_some_and(|n| chars(n, 3, "") && n.chars().all(|c| c.is_ascii_digit()))
);

impl TunnelName {
    pub fn nic(&self) -> Nic {
        Nic(self.0.clone())
    }
}

impl Attribute {
    pub fn uid() -> Self {
        Attribute("uid".into())
    }
}

/// A server, `host` or `host:port`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPort {
    pub host: Domain,
    pub port: Option<u16>,
}

impl FromStr for HostPort {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let Some((host, port)) = s.split_once(':') else { return Ok(HostPort { host: s.parse()?, port: None }) };
        match port.parse() {
            Ok(p) if p > 0 => Ok(HostPort { host: host.parse()?, port: Some(p) }),
            _ => Err(format!("{s:?} has no valid port")),
        }
    }
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{p}", self.host),
            None => self.host.fmt(f),
        }
    }
}
string_type!(HostPort);

/// An IPv4 address with a prefix length, such as `10.0.0.1/24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub len: u8,
}

impl Cidr {
    fn mask(self) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(self.len)).unwrap_or(0)
    }
    pub fn range(self) -> Range {
        let first = self.addr.to_bits() & self.mask();
        Range { first: first.into(), last: (first | !self.mask()).into() }
    }
    /// The network without host bits, such as `10.0.0.0/24`.
    pub fn network(self) -> Cidr {
        Cidr { addr: self.range().first, len: self.len }
    }
}

impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let parsed = s.split_once('/').and_then(|(a, l)| Some((a.parse().ok()?, l.parse().ok()?)));
        match parsed {
            Some((addr, len)) if len <= 32 => Ok(Cidr { addr, len }),
            _ => Err(format!("{s:?} is not an IPv4 address with prefix, such as 10.0.0.1/24")),
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}
string_type!(Cidr);

/// An inclusive address range, `first-last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Range {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

impl Range {
    pub fn contains(self, a: Ipv4Addr) -> bool {
        self.first <= a && a <= self.last
    }
    pub fn covers(self, r: Range) -> bool {
        self.contains(r.first) && self.contains(r.last)
    }
    pub fn overlaps(self, r: Range) -> bool {
        self.first <= r.last && r.first <= self.last
    }
}

impl FromStr for Range {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let parsed = s.split_once('-').and_then(|(a, b)| Some((a.trim().parse().ok()?, b.trim().parse().ok()?)));
        match parsed {
            Some((first, last)) if first <= last => Ok(Range { first, last }),
            _ => Err(format!("{s:?} is not an address range, such as 10.0.0.5-10.0.0.9")),
        }
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}-{}", self.first, self.last)
    }
}
string_type!(Range);

/// A hardware address. Accepts `:` or `-`, always prints lower case with `:`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac([u8; 6]);

impl FromStr for Mac {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let bytes: Option<Vec<u8>> = s
            .split([':', '-'])
            .map(|p| if p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()) { u8::from_str_radix(p, 16).ok() } else { None })
            .collect();
        bytes.and_then(|b| b.try_into().ok()).map(Mac).ok_or_else(|| format!("{s:?} is not a MAC address"))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}
string_type!(Mac);

/// Port list such as `80,443,8000-8080`: sorted, without overlaps, not empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ports(Vec<(u16, u16)>);

impl FromStr for Ports {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let mut all = Vec::new();
        for part in s.split(',').map(str::trim) {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            match (a.parse::<u16>(), b.parse::<u16>()) {
                (Ok(a), Ok(b)) if 0 < a && a <= b => all.push((a, b)),
                _ => return Err(format!("{part:?} is not a port or port range")),
            }
        }
        Ok(Ports(merge(all, |p| p.checked_add(1))))
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (i, (a, b)) in self.0.iter().enumerate() {
            f.write_str(if i > 0 { "," } else { "" })?;
            if a == b { write!(f, "{a}")? } else { write!(f, "{a}-{b}")? }
        }
        Ok(())
    }
}
string_type!(Ports);

impl Ports {
    pub fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }
    /// First and last port of each part.
    pub fn iter(&self) -> impl Iterator<Item = (u16, u16)> {
        self.0.iter().copied()
    }
}

/// Joins overlapping and adjacent address ranges. nftables rejects overlaps.
pub fn merge_ranges(ranges: impl IntoIterator<Item = Range>) -> Vec<Range> {
    let pairs = ranges.into_iter().map(|r| (r.first, r.last)).collect();
    merge(pairs, |a: Ipv4Addr| a.to_bits().checked_add(1).map(Ipv4Addr::from))
        .into_iter()
        .map(|(first, last)| Range { first, last })
        .collect()
}

fn merge<T: Ord + Copy>(mut v: Vec<(T, T)>, next: fn(T) -> Option<T>) -> Vec<(T, T)> {
    v.sort();
    let mut out: Vec<(T, T)> = Vec::new();
    for (a, b) in v {
        match out.last_mut() {
            Some(l) if next(l.1).is_none_or(|n| a <= n) => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_types_reject_unsafe_input() {
        for s in ["", "any", "A", "_a", "a\"b", "a b"] {
            assert!(s.parse::<Id>().is_err(), "{s:?}");
        }
        for s in ["eth0\" drop", "lo", "0eth", "name-far-too-long"] {
            assert!(s.parse::<Nic>().is_err(), "{s:?}");
        }
        for s in ["a..b", "-a.b", "a\nb", ""] {
            assert!(s.parse::<Domain>().is_err(), "{s:?}");
        }
    }

    #[test]
    fn networks() {
        let c: Cidr = "10.1.2.3/20".parse().unwrap();
        assert_eq!(c.range().to_string(), "10.1.0.0-10.1.15.255");
        assert_eq!(c.network().to_string(), "10.1.0.0/20");
        assert_eq!("0.0.0.0/0".parse::<Cidr>().unwrap().range().to_string(), "0.0.0.0-255.255.255.255");
        assert_eq!("10.0.0.1/32".parse::<Cidr>().unwrap().range().to_string(), "10.0.0.1-10.0.0.1");
        for s in ["10.0.0.1", "10.0.0.1/33", "fd00::1/64", "10.0.0/8"] {
            assert!(s.parse::<Cidr>().is_err(), "{s}");
        }
        assert!("10.0.0.9-10.0.0.5".parse::<Range>().is_err());
    }

    #[test]
    fn merging() {
        let r = |s: &str| s.parse::<Range>().unwrap();
        let got = merge_ranges([
            r("10.0.1.0-10.0.1.255"),
            r("10.0.0.0-10.0.0.255"),
            r("10.0.0.5-10.0.0.6"),
            r("255.255.255.255-255.255.255.255"),
        ]);
        assert_eq!(got, [r("10.0.0.0-10.0.1.255"), r("255.255.255.255-255.255.255.255")]);
        assert_eq!(merge_ranges([r("0.0.0.0-255.255.255.255"), r("10.0.0.1-10.0.0.1")]).len(), 1);
        assert_eq!("443,80,81-90,85".parse::<Ports>().unwrap().to_string(), "80-90,443");
        for s in ["", "0", "90-80", "65536", "80,"] {
            assert!(s.parse::<Ports>().is_err(), "{s:?}");
        }
    }

    #[test]
    fn mac() {
        assert_eq!("00-50-56-AB-00-01".parse::<Mac>().unwrap().to_string(), "00:50:56:ab:00:01");
        for s in ["00:50:56:ab:00", "00:50:56:ab:00:+1", "zz:50:56:ab:00:01"] {
            assert!(s.parse::<Mac>().is_err(), "{s}");
        }
    }
}
