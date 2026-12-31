//! Limits the bandwidth of interfaces, and shares it fairly.
//!
//! The kernel can only delay what it sends. What comes in therefore takes a
//! detour through a virtual adapter (ifb) that sends it on to the firewall.

use crate::{model::Interface, system::run};
use serde_json::Value;
use std::fs;

const PREFIX: &str = "limit";

/// The virtual adapter for what comes in. Names of adapters can be too long to
/// add something to them.
fn detour(nic: &str) -> Result<String, String> {
    let index = fs::read_to_string(format!("/sys/class/net/{nic}/ifindex")).map_err(|e| format!("{nic}: {e}"))?;
    Ok(format!("{PREFIX}{}", index.trim()))
}

pub fn is_detour(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn tc(args: &str) -> Result<String, String> {
    run("tc", &args.split(' ').collect::<Vec<_>>())
}

/// Whether the adapter has a queue of this kind.
fn has(dev: &str, kind: &str) -> Result<bool, String> {
    let all: Value = serde_json::from_str(&tc(&format!("-j qdisc show dev {dev}"))?).map_err(|e| format!("tc: {e}"))?;
    Ok(all.as_array().into_iter().flatten().any(|q| q["kind"] == kind))
}

/// `nat` looks behind NAT, so that each computer gets its share and not each
/// connection.
fn queue(dev: &str, megabits: u32, sort: &str) -> String {
    format!("qdisc replace dev {dev} root cake bandwidth {megabits}mbit {sort} nat")
}

/// Sets the limits of an adapter, or takes them away. `i` is `None` if it is not
/// in use.
pub fn set(nic: &str, i: Option<&Interface>) -> Result<(), String> {
    match i.and_then(|i| i.limit_out) {
        Some(n) => drop(tc(&queue(nic, n, "diffserv4 dual-srchost"))?),
        None if has(nic, "cake")? => drop(tc(&format!("qdisc del dev {nic} root"))?),
        None => {}
    }
    let detour = detour(nic)?;
    let there = fs::exists(format!("/sys/class/net/{detour}")).unwrap_or(false);
    let Some(n) = i.and_then(|i| i.limit_in) else {
        if has(nic, "ingress")? {
            tc(&format!("qdisc del dev {nic} ingress"))?;
        }
        if there {
            run("ip", &["link", "del", &detour])?;
        }
        return Ok(());
    };
    if !there {
        run("ip", &["link", "add", &detour, "type", "ifb"])?;
    }
    run("ip", &["link", "set", &detour, "up"])?;
    // Marks for priority from outside mean nothing here.
    tc(&queue(&detour, n, "besteffort dual-dsthost ingress"))?;
    if !has(nic, "ingress")? {
        tc(&format!("qdisc add dev {nic} handle ffff: ingress"))?;
    }
    // This kind of filter cannot be replaced.
    if !tc(&format!("filter show dev {nic} parent ffff:"))?.contains(&format!("device {detour})")) {
        tc(&format!("filter add dev {nic} parent ffff: protocol all matchall action mirred egress redirect dev {detour}"))?;
    }
    Ok(())
}
