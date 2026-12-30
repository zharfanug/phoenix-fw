//! DHCP leases, and what follows from them: the addresses of MAC objects and
//! the DNS names of clients.

use crate::model::*;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
    path::Path,
};

/// Where Kea keeps its leases.
pub const DIR: &str = "/var/lib/kea";
const FILE: &str = "dhcp4.leases";

/// Names that clients may not take. Others look them up without asking.
const RESERVED: [&str; 6] = ["fw", "gateway", "isatap", "localhost", "router", "wpad"];

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    /// As sent by the client, so not to be trusted.
    pub hostname: String,
    /// Seconds since 1970.
    pub expires: u64,
}

/// Reads all leases that are valid at `now`.
///
/// Kea appends to one file and replaces it by a cleaned one from time to time.
/// The order is the one Kea itself uses at start: the later entry wins.
pub fn read(dir: &Path, now: u64) -> io::Result<Vec<Lease>> {
    let all: BTreeMap<_, _> = lines(dir)?.iter().filter_map(|l| parse(l)).collect();
    Ok(all.into_values().flatten().filter(|l| l.expires > now).collect())
}

/// The lines of all files, oldest first.
fn lines(dir: &Path) -> io::Result<Vec<String>> {
    let part = |suffix: &str| match fs::read_to_string(dir.join(format!("{FILE}{suffix}"))) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some),
    };
    let mut parts = match part(".completed")? {
        Some(all) => vec![all],
        None => [part(".2")?, part(".1")?].into_iter().flatten().collect(),
    };
    parts.extend(part("")?);
    Ok(parts.iter().flat_map(|p| p.lines()).map(String::from).collect())
}

/// All entries as one short file, for the other firewall of a pair.
pub fn export(dir: &Path) -> io::Result<String> {
    let mut head = String::new();
    let mut last = BTreeMap::new();
    for line in lines(dir)? {
        if line.starts_with("address,") {
            head = line;
        } else if let Some((ip, _)) = parse(&line) {
            last.insert(ip, line);
        }
    }
    Ok(if head.is_empty() { head } else { [head].into_iter().chain(last.into_values()).map(|l| l + "\n").collect() })
}

/// Replaces all entries. Kea must not run.
pub fn import(dir: &Path, text: &str) -> io::Result<()> {
    let tmp = dir.join("dhcp4.new");
    fs::write(&tmp, text)?;
    // Kea writes to it later.
    let owner = fs::metadata(dir)?;
    std::os::unix::fs::chown(&tmp, Some(owner.uid()), Some(owner.gid()))?;
    fs::rename(tmp, dir.join(FILE))?;
    for suffix in [".completed", ".2", ".1"] {
        match fs::remove_file(dir.join(format!("{FILE}{suffix}"))) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// One line: address, hwaddr, client id, lifetime, expiry, subnet, two flags,
/// host name, state. A lease that is not in use gives `None` for its address.
fn parse(line: &str) -> Option<(Ipv4Addr, Option<Lease>)> {
    let f: Vec<_> = line.split(',').collect();
    let ip = f.first()?.parse().ok()?;
    let lifetime: u64 = f.get(3)?.parse().ok()?;
    let expires = f.get(4)?.parse().ok()?;
    let used = *f.get(9)? == "0" && lifetime > 0;
    let lease = f.get(1)?.parse().ok().map(|mac| Lease { ip, mac, hostname: f[8].trim_end_matches('.').to_lowercase(), expires });
    Some((ip, lease.filter(|_| used)))
}

/// Current addresses of every MAC object.
pub fn members(c: &Config, leases: &[Lease]) -> HashMap<Id, BTreeSet<Ipv4Addr>> {
    let objects = c.addresses.iter().filter_map(|a| match &a.value {
        AddressValue::Mac(m) => Some((a.id.clone(), m)),
        _ => None,
    });
    objects.map(|(id, m)| (id, leases.iter().filter(|l| l.mac == *m).map(|l| l.ip).collect())).collect()
}

/// DNS names of clients, for the networks that register them. A name in use
/// stays with its owner, given in `now`. Reservations come first.
pub fn names(c: &Config, leases: &[Lease], now: &BTreeMap<String, Ipv4Addr>) -> BTreeMap<String, Ipv4Addr> {
    let fixed: BTreeSet<String> = c.dns.records.iter().map(|r| r.name.to_string().to_lowercase()).collect();
    let mut found = Vec::new();
    for d in c.dhcp.iter().filter(|d| d.register_names) {
        let (Some(domain), Some(net)) = (&d.domain, c.interfaces.iter().find(|i| i.name == d.interface).and_then(|i| i.address)) else {
            continue;
        };
        for l in leases.iter().filter(|l| net.range().contains(l.ip)) {
            let reserved =
                d.reservations.iter().find(|r| r.ip == l.ip).and_then(|r| r.hostname.as_ref()).map(|h| h.to_string().to_lowercase());
            let is_reserved = reserved.is_some();
            let host = reserved.unwrap_or_else(|| l.hostname.split('.').next().unwrap_or_default().into());
            let good = (1..=63).contains(&host.len())
                && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !host.starts_with('-')
                && !host.ends_with('-');
            let name = format!("{host}.{domain}").to_lowercase();
            if good
                && (is_reserved || !RESERVED.contains(&host.as_str()))
                && host != c.hostname.to_string().to_lowercase()
                && !fixed.contains(&name)
            {
                let order = if is_reserved { 0 } else { 1 + u8::from(now.get(&name) != Some(&l.ip)) };
                found.push((order, l.ip, name));
            }
        }
    }
    found.sort();
    let mut out = BTreeMap::new();
    for (_, ip, name) in found {
        out.entry(name).or_insert(ip);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HEAD: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n";

    fn lease(ip: &str, mac: u8, host: &str) -> Lease {
        Lease { ip: ip.parse().unwrap(), mac: format!("00:50:56:00:00:{mac:02x}").parse().unwrap(), hostname: host.into(), expires: 100 }
    }

    #[test]
    fn later_entries_win() {
        let d = tempfile::tempdir().unwrap();
        let put = |suffix: &str, text: &str| fs::write(d.path().join(format!("{FILE}{suffix}")), format!("{HEAD}{text}")).unwrap();
        assert_eq!(read(d.path(), 0).unwrap(), [], "before the first start of Kea");
        put(".2", "10.0.0.1,00:50:56:00:00:01,,60,100,1,0,0,a,0,,0\n10.0.0.2,00:50:56:00:00:02,,60,100,1,0,0,B.Example.com.,0,,0\n");
        put("", "10.0.0.1,00:50:56:00:00:01,,0,100,1,0,0,a,0,,0\n10.0.0.3,00:50:56:00:00:03,,60,100,1,0,0,,1,,0\n10.0.0.4,00:50:5");
        assert_eq!(read(d.path(), 50).unwrap(), [lease("10.0.0.2", 2, "b.example.com")], "released, declined, half a line");
        assert_eq!(read(d.path(), 100).unwrap(), [], "expired");

        let copy = tempfile::tempdir().unwrap();
        assert_eq!(export(copy.path()).unwrap(), "");
        fs::write(copy.path().join("dhcp4.leases.2"), "old").unwrap();
        import(copy.path(), &export(d.path()).unwrap()).unwrap();
        assert_eq!(read(copy.path(), 50).unwrap(), read(d.path(), 50).unwrap());
        assert_eq!(export(copy.path()).unwrap(), export(d.path()).unwrap());
        assert_eq!(fs::read_dir(copy.path()).unwrap().count(), 1);
    }

    #[test]
    fn objects_and_names() {
        let c: Config = serde_json::from_value(json!({
            "hostname": "fw1",
            "zones": [{"id": "lan", "name": "lan"}],
            "interfaces": [{"name": "eth1", "zone": "lan", "mode": "static", "address": "10.0.0.1/24"}],
            "addresses": [{"id": "vm", "name": "vm", "type": "mac", "value": "00:50:56:00:00:01"}, {"id": "off", "name": "off", "type": "mac", "value": "00:50:56:00:00:99"}],
            "dns": {"records": [{"name": "www.lan.test", "ip": "192.0.2.1"}]},
            "dhcp": [{"interface": "eth1", "ranges": ["10.0.0.10-10.0.0.99"], "domain": "lan.test", "register_names": true,
                      "reservations": [{"mac": "00:50:56:00:00:05", "ip": "10.0.0.5", "hostname": "nas"}]}]
        }))
        .unwrap();
        let leases = [
            lease("10.0.0.5", 5, ""),
            lease("10.0.0.10", 1, "pc.other.test"),
            lease("10.0.0.11", 2, "pc"),
            lease("10.0.0.12", 3, "nas"),
            lease("10.0.0.13", 4, "wpad"),
            lease("10.0.0.14", 6, "www"),
            lease("10.0.0.15", 7, "fw1"),
            lease("10.0.0.16", 8, "a\" b"),
            lease("10.9.0.1", 9, "elsewhere"),
        ];
        let m = members(&c, &leases);
        assert_eq!(m[&"vm".parse().unwrap()], ["10.0.0.10".parse().unwrap()].into());
        assert!(m[&"off".parse().unwrap()].is_empty());

        let show = |n: &BTreeMap<String, Ipv4Addr>| n.iter().map(|(n, i)| format!("{n}={i}")).collect::<Vec<_>>();
        let n = names(&c, &leases, &BTreeMap::new());
        assert_eq!(show(&n), ["nas.lan.test=10.0.0.5", "pc.lan.test=10.0.0.10"]);
        let owner = [("pc.lan.test".to_string(), "10.0.0.11".parse().unwrap())].into();
        assert_eq!(show(&names(&c, &leases, &owner)), ["nas.lan.test=10.0.0.5", "pc.lan.test=10.0.0.11"], "the owner keeps the name");
    }
}
