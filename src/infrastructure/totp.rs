//! RFC 6238 TOTP (HMAC-SHA-1, 6 digits, 30 s) for **account** MFA.
//! HMAC comes from the RustCrypto `hmac`/`sha1` crates; this module only
//! implements the RFC 4226 truncation and time-step logic.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// Time step in seconds.
pub const STEP_SECS: i64 = 30;
/// Number of digits.
pub const DIGITS: u32 = 6;
/// Secret length in bytes (160 bits, RFC 4226 recommendation).
pub const SECRET_LEN: usize = 20;

/// HOTP value for a counter (RFC 4226 §5.3).
pub fn hotp(secret: &[u8], counter: u64) -> Option<u32> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).ok()?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest.last()? & 0x0f);
    let slice: [u8; 4] = digest.get(offset..offset + 4)?.try_into().ok()?;
    let binary = u32::from_be_bytes(slice) & 0x7fff_ffff;
    Some(binary % 10u32.pow(DIGITS))
}

/// Time step for a Unix timestamp.
pub const fn step_at(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(STEP_SECS)
}

/// Verify `code` against steps `now-1 ..= now+1`. Returns the matched step,
/// which the caller must persist and require future codes to exceed (replay
/// protection). Codes at or before `last_used_step` are rejected.
pub fn verify(secret: &[u8], code: &str, unix_secs: i64, last_used_step: Option<i64>) -> Option<i64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = step_at(unix_secs);
    let mut matched = None;
    // Check every candidate (no early exit) to keep timing uniform.
    for step in (current - 1)..=(current + 1) {
        let Ok(counter) = u64::try_from(step) else { continue };
        let Some(value) = hotp(secret, counter) else { continue };
        let expected = format!("{value:0width$}", width = DIGITS as usize);
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) && last_used_step.is_none_or(|last| step > last) {
            matched = Some(step);
        }
    }
    matched
}

/// RFC 4648 base32 (no padding) — the encoding authenticator apps expect.
pub fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B (SHA-1 seed), truncated to 6 digits.
    const SEED: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_vectors() {
        let cases = [
            (59, 94_287_082u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
        ];
        for (t, eight_digits) in cases {
            let step = u64::try_from(step_at(t)).unwrap_or_default();
            assert_eq!(hotp(SEED, step), Some(eight_digits % 1_000_000), "t={t}");
        }
    }

    #[test]
    fn rfc4226_vectors() {
        let expected = [
            755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489,
        ];
        for (counter, value) in expected.iter().enumerate() {
            assert_eq!(hotp(SEED, counter as u64), Some(*value));
        }
    }

    #[test]
    fn verify_window_and_replay() {
        let t = 1_111_111_109;
        let code = format!("{:06}", hotp(SEED, step_at(t) as u64).unwrap_or_default());
        assert_eq!(verify(SEED, &code, t, None), Some(step_at(t)));
        assert_eq!(
            verify(SEED, &code, t + 30, None),
            Some(step_at(t)),
            "previous step accepted"
        );
        assert_eq!(verify(SEED, &code, t + 90, None), None, "outside window");
        assert_eq!(verify(SEED, &code, t, Some(step_at(t))), None, "replay rejected");
        assert_eq!(verify(SEED, "12345", t, None), None);
        assert_eq!(verify(SEED, "abcdef", t, None), None);
    }

    #[test]
    fn base32_rfc4648_vectors() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }
}
