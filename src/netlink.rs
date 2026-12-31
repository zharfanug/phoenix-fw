//! Messages of the kernel's netfilter: length-prefixed records, padded to 4
//! bytes.

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};
use std::io;

const ERROR: u16 = 2;

pub fn num<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.get(..N)?.try_into().ok()
}
pub fn be16(b: &[u8]) -> u16 {
    num(b).map_or(0, u16::from_be_bytes)
}
pub fn be32(b: &[u8]) -> u32 {
    num(b).map_or(0, u32::from_be_bytes)
}
pub fn be64(b: &[u8]) -> u64 {
    num(b).map_or(0, u64::from_be_bytes)
}

/// Splits off one record of `len` bytes and its padding.
pub fn take<'a>(b: &mut &'a [u8], len: usize, header: usize) -> Option<&'a [u8]> {
    let all: &'a [u8] = b;
    let body = all.get(header..len)?;
    *b = all.get(len.next_multiple_of(4)..).unwrap_or_default();
    Some(body)
}

pub fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u32::from_ne_bytes(num(b)?) as usize;
        let kind = u16::from_ne_bytes(num(b.get(4..)?)?);
        Some((kind, take(&mut b, len, 16)?))
    })
}

pub fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u16::from_ne_bytes(num(b)?) as usize;
        let kind = u16::from_ne_bytes(num(b.get(2..)?)?) & 0x3fff;
        Some((kind, take(&mut b, len, 4)?))
    })
}

pub fn open_socket() -> io::Result<Socket> {
    let mut s = Socket::new(NETLINK_NETFILTER)?;
    s.bind_auto()?;
    s.set_rx_buf_sz(8 << 20)?;
    Ok(s)
}

/// Builds a request about a queue or log group.
pub fn request(kind: u16, group: u16, acknowledge: bool, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut m = vec![0; 4];
    m.extend(kind.to_ne_bytes());
    m.extend(if acknowledge { 5u16 } else { 1 }.to_ne_bytes());
    m.extend([0; 8]);
    m.extend([2, 0]); // IPv4
    m.extend(group.to_be_bytes());
    for (kind, value) in attributes {
        m.extend((4 + value.len() as u16).to_ne_bytes());
        m.extend(kind.to_ne_bytes());
        m.extend(*value);
        m.resize(m.len().next_multiple_of(4), 0);
    }
    let len = m.len() as u32;
    m[..4].copy_from_slice(&len.to_ne_bytes());
    m
}

/// Sends a request and waits for the answer. Other messages that arrive
/// before it are lost.
pub fn ask(s: &Socket, kind: u16, group: u16, attributes: &[(u16, &[u8])]) -> io::Result<()> {
    s.send_to(&request(kind, group, true, attributes), &SocketAddr::new(0, 0), 0)?;
    let error = loop {
        let (reply, _) = s.recv_from_full()?;
        if let Some((_, body)) = messages(&reply).find(|(k, _)| *k == ERROR) {
            break num(body).map_or(0, i32::from_ne_bytes);
        }
    };
    if error == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(-error)) }
}
