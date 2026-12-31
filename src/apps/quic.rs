//! Opens the first packets of QUIC connections. Their keys come from the
//! connection id, which is sent in the clear (RFC 9001, RFC 9369), so anyone on
//! the way can read them.

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, quic},
    hkdf::{self, HKDF_SHA256, KeyType, Salt},
};
use std::collections::BTreeMap;

struct Version {
    number: u32,
    salt: [u8; 20],
    /// Type bits of an Initial packet.
    initial: u8,
    labels: [&'static str; 3],
}

const VERSIONS: [Version; 2] = [
    Version {
        number: 1,
        salt: [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a],
        initial: 0,
        labels: ["quic key", "quic iv", "quic hp"],
    },
    Version {
        number: 0x6b33_43cf,
        salt: [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9],
        initial: 1,
        labels: ["quicv2 key", "quicv2 iv", "quicv2 hp"],
    },
];

/// The handshake is not larger, also with post-quantum keys.
const MAX_HELLO: usize = 16 << 10;

/// What is known of a connection so far.
#[derive(Debug, Default)]
pub struct Quic {
    /// Connection id of the first packet. Later ones have another, but their
    /// keys still come from this one, unless the server asked for a new start.
    first_id: Option<Vec<u8>>,
    pieces: BTreeMap<usize, Vec<u8>>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn skip_numbers(&mut self, n: usize) -> Option<()> {
        (0..n).try_for_each(|_| self.number().map(drop))
    }
    fn number(&mut self) -> Option<usize> {
        let first = self.byte()?;
        let more = self.take((1 << (first >> 6)) - 1)?;
        let n = more.iter().fold(u64::from(first & 0x3f), |n, b| n << 8 | u64::from(*b));
        usize::try_from(n).ok()
    }
}

/// Whether this can be the start of a connection.
pub fn is_long_header(b: &[u8]) -> bool {
    // The header, and an id of at least 8 bytes in the first packet.
    b.len() >= 1200 && b[0] & 0xc0 == 0xc0 && (8..=20).contains(&b[5])
}

struct Length(usize);
impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand<const N: usize>(from: &hkdf::Prk, label: &str) -> Option<[u8; N]> {
    let (size, name) = (u16::try_from(N).ok()?.to_be_bytes(), [b"tls13 ", label.as_bytes()].concat());
    let info: [&[u8]; 4] = [&size, &[u8::try_from(name.len()).ok()?], &name, &[0]];
    let mut out = [0; N];
    from.expand(&info, Length(N)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

/// Decrypts one packet. `packet` ends where the packet ends, and its packet
/// number starts at `at`.
fn open(v: &Version, id: &[u8], packet: &[u8], at: usize) -> Option<Vec<u8>> {
    let start = Salt::new(HKDF_SHA256, &v.salt).extract(id);
    let secret = hkdf::Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&start, "client in")?);
    let key = UnboundKey::new(&aead::AES_128_GCM, &expand::<16>(&secret, v.labels[0])?).ok()?;
    let mut nonce: [u8; 12] = expand(&secret, v.labels[1])?;
    let mask = quic::HeaderProtectionKey::new(&quic::AES_128, &expand::<16>(&secret, v.labels[2])?).ok()?;
    let mask = mask.new_mask(packet.get(at + 4..at + 20)?).ok()?;

    let mut header = packet.get(..at + 4)?.to_vec();
    header[0] ^= mask[0] & 0x0f;
    let size = usize::from(header[0] & 3) + 1;
    header.truncate(at + size);
    for (n, m) in mask[1..=size].iter().enumerate() {
        header[at + n] ^= m;
        nonce[12 - size + n] ^= header[at + n];
    }
    let mut body = packet.get(at + size..)?.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce);
    let len = LessSafeKey::new(key).open_in_place(nonce, Aad::from(&header), &mut body).ok()?.len();
    body.truncate(len);
    Some(body)
}

impl Quic {
    pub fn size(&self) -> usize {
        self.pieces.values().map(Vec::len).sum()
    }

    /// Adds a datagram from the client. Returns the handshake as far as it is
    /// complete from its start.
    pub fn add(&mut self, datagram: &[u8]) -> Vec<u8> {
        let mut rest = datagram;
        while let Some(used) = self.packet(rest) {
            rest = &rest[used..];
        }
        let mut out = Vec::new();
        for (at, piece) in &self.pieces {
            match out.len().checked_sub(*at) {
                Some(known) => out.extend(piece.iter().skip(known)),
                None => break,
            }
        }
        out
    }

    /// Reads the first packet and returns its length.
    fn packet(&mut self, b: &[u8]) -> Option<usize> {
        let mut r = Reader(b);
        let first = r.byte()?;
        let number = r.take(4)?.iter().fold(0, |n, b| n << 8 | u32::from(*b));
        let v = VERSIONS.iter().find(|v| v.number == number)?;
        if first & 0xc0 != 0xc0 {
            return None;
        }
        let kind = first >> 4 & 3;
        let id_len = r.byte()?;
        let id = r.take(id_len.into())?;
        let own_len = r.byte()?;
        r.take(own_len.into())?;
        if kind == v.initial {
            let token = r.number()?;
            r.take(token)?;
        }
        let len = r.number()?;
        let at = b.len() - r.0.len();
        r.take(len)?;
        let end = at + len;
        if kind == v.initial {
            let first_id = self.first_id.get_or_insert_with(|| id.to_vec());
            let open_with = |id: &[u8]| open(v, id, &b[..end], at);
            if let Some(body) = open_with(first_id).or_else(|| open_with(id)) {
                self.frames(&body);
            }
        }
        Some(end)
    }

    fn frames(&mut self, body: &[u8]) -> Option<()> {
        let mut r = Reader(body);
        loop {
            match r.byte()? {
                0 | 1 => {}
                kind @ (2 | 3) => {
                    let (_largest, _delay, ranges, _first) = (r.number()?, r.number()?, r.number()?, r.number()?);
                    for _ in 0..ranges {
                        r.skip_numbers(2)?;
                    }
                    if kind == 3 {
                        r.skip_numbers(3)?;
                    }
                }
                6 => {
                    let (at, len) = (r.number()?, r.number()?);
                    let data = r.take(len)?;
                    if at.saturating_add(len) <= MAX_HELLO && self.size() + len <= 2 * MAX_HELLO && self.pieces.len() < 256 {
                        let piece = self.pieces.entry(at).or_default();
                        if piece.len() < data.len() {
                            *piece = data.to_vec();
                        }
                    }
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    }

    /// Makes an Initial packet with pieces of a handshake, as a client does.
    pub fn initial(version: usize, id: &[u8], number: u8, pieces: &[(usize, &[u8])]) -> Vec<u8> {
        let v = &VERSIONS[version];
        let number16 = |n: usize| (u16::try_from(n).unwrap() | 0x4000).to_be_bytes();
        let mut body = vec![1];
        for (at, data) in pieces {
            body.push(6);
            body.extend(number16(*at));
            body.extend(number16(data.len()));
            body.extend(*data);
        }
        body.resize(body.len().max(1180), 0);
        let mut head = vec![0xc0 | v.initial << 4];
        head.extend(v.number.to_be_bytes());
        head.push(u8::try_from(id.len()).unwrap());
        head.extend(id);
        head.extend([0, 0]);
        head.extend(number16(body.len() + 1 + 16));
        let at = head.len();
        head.push(number);

        let start = Salt::new(HKDF_SHA256, &v.salt).extract(id);
        let secret = hkdf::Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&start, "client in").unwrap());
        let key = UnboundKey::new(&aead::AES_128_GCM, &expand::<16>(&secret, v.labels[0]).unwrap()).unwrap();
        let mut nonce: [u8; 12] = expand(&secret, v.labels[1]).unwrap();
        nonce[11] ^= number;
        LessSafeKey::new(key).seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&head), &mut body).unwrap();
        let hp = quic::HeaderProtectionKey::new(&quic::AES_128, &expand::<16>(&secret, v.labels[2]).unwrap()).unwrap();
        let mask = hp.new_mask(&body[3..19]).unwrap();
        head[0] ^= mask[0] & 0x0f;
        head[at] ^= mask[1];
        [head, body].concat()
    }

    #[test]
    fn keys_of_the_standard() {
        // RFC 9001, appendix A.1
        let start = Salt::new(HKDF_SHA256, &VERSIONS[0].salt).extract(&hex("8394c8f03e515708"));
        let secret = expand::<32>(&start, "client in").unwrap();
        assert_eq!(secret[..], hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
        let secret = hkdf::Prk::new_less_safe(HKDF_SHA256, &secret);
        assert_eq!(expand::<16>(&secret, "quic key").unwrap()[..], hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(expand::<12>(&secret, "quic iv").unwrap()[..], hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(expand::<16>(&secret, "quic hp").unwrap()[..], hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn pieces_in_any_order() {
        for version in [0, 1] {
            let mut q = Quic::default();
            let id = [7; 8];
            assert_eq!(q.add(&initial(version, &id, 0, &[(5, b"fgh"), (20, b"x")])), b"");
            assert_eq!(q.add(&initial(version, &id, 1, &[(0, b"abcde"), (3, b"defg")])), b"abcdefgh");
            // After a new start by the server, the keys change.
            assert_eq!(q.add(&initial(version, &[9; 12], 2, &[(8, b"ij")])), b"abcdefghij");
        }
        let mut damaged = initial(0, &[7; 8], 0, &[(0, b"abc")]);
        damaged[600] ^= 1;
        assert_eq!(Quic::default().add(&damaged), b"");
        for n in 0..damaged.len() {
            Quic::default().add(&damaged[..n]);
        }
    }
}
