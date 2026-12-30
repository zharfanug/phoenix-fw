//! Six-digit codes from an authenticator app (RFC 6238).

use aws_lc_rs::hmac;
use qrcodegen::{QrCode, QrCodeEcc};
use std::fmt::Write;

pub const STEP_SECONDS: u64 = 30;

pub fn new_secret() -> [u8; 20] {
    let mut b = [0; 20];
    getrandom::fill(&mut b).expect("the system has no random source");
    b
}

/// The code of one time step.
pub fn code(secret: &[u8], step: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let h = tag.as_ref();
    let at = usize::from(h[19] & 15);
    let n = u32::from_be_bytes([h[at] & 127, h[at + 1], h[at + 2], h[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

/// The time step of a correct code. Clocks may differ by one step. Steps up to
/// `last` were used before and do not count again.
pub fn check(secret: &[u8], given: &str, now: u64, last: u64) -> Option<u64> {
    let step = now / STEP_SECONDS;
    (step.saturating_sub(1)..=step + 1).find(|s| *s > last && code(secret, *s) == given.trim())
}

pub fn base32(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits: Vec<u8> = bytes.iter().flat_map(|b| (0..8).rev().map(move |i| b >> i & 1)).collect();
    bits.chunks(5).map(|c| char::from(LETTERS[(0..5).fold(0, |n, i| n << 1 | usize::from(*c.get(i).unwrap_or(&0)))])).collect()
}

/// What an authenticator app reads from the QR code.
pub fn url(secret: &[u8], account: &str, host: &str) -> String {
    format!("otpauth://totp/{host}:{}?secret={}&issuer={host}", account.replace(':', "%3A"), base32(secret))
}

/// A QR code as its width and an SVG path with one square per dark module.
pub fn qr(text: &str) -> Option<(i32, String)> {
    let q = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let mut path = String::new();
    for y in 0..q.size() {
        for x in (0..q.size()).filter(|x| q.get_module(*x, y)) {
            let _ = write!(path, "M{x} {y}h1v1h-1z");
        }
    }
    Some((q.size(), path))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"12345678901234567890";

    /// The last six digits of the examples in RFC 6238.
    #[test]
    fn published_examples() {
        for (now, want) in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")] {
            assert_eq!(code(SECRET, now / STEP_SECONDS), want);
        }
        assert_eq!(base32(SECRET), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32(b"fo"), "MZXQ");
    }

    #[test]
    fn window_and_reuse() {
        let c = code(SECRET, 100);
        for (now, last, want) in
            [(3000, 0, Some(100)), (2970, 0, Some(100)), (3059, 0, Some(100)), (2969, 0, None), (3060, 0, None), (3000, 100, None)]
        {
            assert_eq!(check(SECRET, &c, now, last), want, "at {now} after {last}");
        }
        assert_eq!(check(SECRET, "", 3000, 0), None);
    }
}
