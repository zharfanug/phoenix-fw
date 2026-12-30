//! Management daemon of the Phoenix firewall.

pub mod access;
pub mod accounts;
pub mod api;
pub mod capture;
pub mod devices;
pub mod diff;
pub mod directory;
pub mod first_boot;
pub mod ha;
pub mod health;
pub mod leases;
pub mod logs;
pub mod lookup;
pub mod model;
pub mod nft;
pub mod ospf;
pub mod pair;
pub mod release;
pub mod store;
pub mod syslog;
pub mod system;
pub mod tls;
pub mod totp;
pub mod web;
pub mod wireguard;
