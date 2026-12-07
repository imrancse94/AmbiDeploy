//! Time-based one-time passwords (RFC 6238) with the parameters every
//! authenticator app supports: HMAC-SHA1, 30 second steps, 6 digits.

use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;

const PERIOD: u64 = 30;
const SECRET_LEN: usize = 20;
/// Steps of clock drift accepted on either side.
const SKEW: u64 = 1;
const RECOVERY_CODES: usize = 10;

pub fn generate_secret() -> Vec<u8> {
    let mut s = vec![0u8; SECRET_LEN];
    OsRng.fill_bytes(&mut s);
    s
}

/// RFC 4648 base32 without padding, the form authenticator apps accept.
pub fn base32(data: &[u8]) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = String::new();
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(SET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(SET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// HOTP value (RFC 4226 dynamic truncation) for one time step.
fn code_for_step(secret: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&step.to_be_bytes());
    let d = mac.finalize().into_bytes();
    let off = usize::from(d[d.len() - 1] & 0x0f);
    let word = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
    (word & 0x7fff_ffff) % 1_000_000
}

/// The code an authenticator shows at `unix_time`.
pub fn code_at(secret: &[u8], unix_time: u64) -> String {
    format!("{:06}", code_for_step(secret, unix_time / PERIOD))
}

/// Returns the time step the code belongs to. The caller must refuse steps
/// it has already accepted.
pub fn verify(secret: &[u8], code: &str, unix_time: u64) -> Option<u64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = unix_time / PERIOD;
    (now.saturating_sub(SKEW)..=now + SKEW).find(|&step| {
        let expected = format!("{:06}", code_for_step(secret, step));
        crate::constant_time_eq(expected.as_bytes(), code.as_bytes())
    })
}

/// `otpauth://` URI encoded into the enrollment QR code.
pub fn otpauth_uri(secret: &[u8], account: &str) -> String {
    let label: String = account
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    format!(
        "otpauth://totp/AmbiDeploy:{label}?secret={}&issuer=AmbiDeploy",
        base32(secret)
    )
}

/// Fresh single-use recovery codes, `xxxxx-xxxxx`.
pub fn recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let s = crate::random_alnum(10).to_ascii_lowercase();
            format!("{}-{}", &s[..5], &s[5..])
        })
        .collect()
}

/// Stored form of a recovery code; ignores case, dashes and spaces.
pub fn recovery_hash(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    crate::sha256_hex(norm.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B (SHA-1), truncated to 6 digits.
        let s = b"12345678901234567890";
        for (t, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(code_at(s, t), code, "t={t}");
        }
    }

    #[test]
    fn drift_window_and_format() {
        let s = generate_secret();
        let now = 1_700_000_000;
        let step = now / PERIOD;
        assert_eq!(verify(&s, &code_at(&s, now - 30), now), Some(step - 1));
        assert_eq!(verify(&s, &code_at(&s, now + 30), now), Some(step + 1));
        let old = code_at(&s, now - 90);
        if ![now - 30, now, now + 30]
            .iter()
            .any(|&t| code_at(&s, t) == old)
        {
            assert_eq!(verify(&s, &old, now), None);
        }
        assert_eq!(verify(&s, "12345", now), None);
        assert_eq!(verify(&s, "abcdef", now), None);
    }

    #[test]
    fn encodings() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert!(
            otpauth_uri(b"foobar", "a b")
                .starts_with("otpauth://totp/AmbiDeploy:a%20b?secret=MZXW6YTBOI&")
        );
        let codes = recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(codes[0].len(), 11);
        assert_eq!(
            recovery_hash(&codes[0]),
            recovery_hash(&codes[0].to_uppercase().replace('-', " "))
        );
    }
}
