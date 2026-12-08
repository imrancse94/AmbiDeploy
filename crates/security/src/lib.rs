//! Cryptographic primitives used across AmbiDeploy. Nothing here implements
//! cryptography itself: it wraps audited RustCrypto crates with safe defaults.

pub mod backup;
pub mod certs;
pub mod pki;
pub mod totp;

use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, OsRng as AeadRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("password hashing failed")]
    Hash,
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    #[error("master key file is invalid: {0}")]
    InvalidKey(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

// ---------- passwords (Argon2id) ----------

/// Argon2id with OWASP-recommended parameters (19 MiB, t=2, p=1): bounded
/// memory so login bursts cannot exhaust a small VPS.
fn argon2() -> Argon2<'static> {
    let params = Params::new(19 * 1024, 2, 1, None).expect("static argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, SecurityError> {
    let salt = SaltString::generate(&mut AeadRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| SecurityError::Hash)
}

/// Constant-time verification. Returns false for malformed hashes.
pub fn verify_password(password: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => argon2()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// A hash of a random password, used to equalize timing when a login names
/// an unknown user.
pub fn dummy_password_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| hash_password(&random_token(16)).expect("hash dummy"))
}

/// Minimal password policy: length only (NIST SP 800-63B style).
pub fn check_password_policy(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < 12 {
        return Err("password must be at least 12 characters");
    }
    if password.len() > 1024 {
        return Err("password must be at most 1024 bytes");
    }
    Ok(())
}

// ---------- tokens ----------

/// URL-safe random token with `bytes` bytes of entropy.
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Random password of ASCII letters and digits (no characters that need
/// escaping in URLs, shells or configuration files), via rejection
/// sampling so every character is equally likely.
pub fn random_alnum(len: usize) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut b = [0u8; 64];
    while out.len() < len {
        OsRng.fill_bytes(&mut b);
        for x in b {
            // 62 * 4 = 248: reject 248..=255 to avoid modulo bias.
            if x < 248 && out.len() < len {
                out.push(SET[(x % 62) as usize] as char);
            }
        }
    }
    out
}

/// SHA-256 hex digest. Session ids and API tokens are stored hashed so a
/// database leak does not yield usable credentials.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.ct_eq(b).into()
}

// ---------- webhooks ----------

/// Verify a GitHub-style `sha256=<hex>` HMAC signature in constant time.
pub fn verify_hmac_sha256(secret: &[u8], body: &[u8], signature_header: &str) -> bool {
    let Some(hex_sig) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

pub fn sign_hmac_sha256(secret: &[u8], body: &[u8]) -> String {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

// ---------- secret encryption (AES-256-GCM) ----------

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const ENVELOPE_VERSION: u8 = 1;

/// Holds the master key in memory. Ciphertexts are versioned and bound to an
/// associated-data context (e.g. `env:<app_id>:<key>`) so a ciphertext cannot
/// be moved to another row and still decrypt.
pub struct SecretBox {
    cipher: Aes256Gcm,
    /// Root key for backup files, derived from the master key.
    backup_root: [u8; 32],
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox(<redacted>)")
    }
}

impl SecretBox {
    pub fn from_key(key: &[u8]) -> Result<Self, SecurityError> {
        if key.len() != KEY_LEN {
            return Err(SecurityError::InvalidKey(format!(
                "expected {KEY_LEN} bytes, got {}",
                key.len()
            )));
        }
        Ok(Self {
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)),
            backup_root: backup::master_backup_root(key),
        })
    }

    pub fn generate_key() -> [u8; KEY_LEN] {
        let mut k = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut k);
        k
    }

    /// Secret for encrypting backups with this installation's master key.
    pub fn backup_secret(&self) -> backup::BackupSecret {
        backup::BackupSecret::Master(self.backup_root)
    }

    /// Load the key file, refusing world/group-readable files on Unix.
    pub fn load(path: &Path) -> Result<Self, SecurityError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(SecurityError::InvalidKey(format!(
                    "{} must not be accessible by group/others (mode {:o})",
                    path.display(),
                    mode & 0o777
                )));
            }
        }
        let bytes = std::fs::read(path)?;
        Self::from_key(&bytes)
    }

    /// Encrypt to `base64url(version || nonce || ciphertext+tag)`.
    pub fn encrypt(&self, plaintext: &[u8], aad: &str) -> Result<String, SecurityError> {
        let nonce = Aes256Gcm::generate_nonce(&mut AeadRng);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SecurityError::Encrypt)?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    pub fn decrypt(&self, envelope: &str, aad: &str) -> Result<Vec<u8>, SecurityError> {
        let raw = URL_SAFE_NO_PAD
            .decode(envelope)
            .map_err(|_| SecurityError::Decrypt)?;
        if raw.len() < 1 + NONCE_LEN + 16 || raw[0] != ENVELOPE_VERSION {
            return Err(SecurityError::Decrypt);
        }
        let nonce = Nonce::from_slice(&raw[1..1 + NONCE_LEN]);
        self.cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &raw[1 + NONCE_LEN..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SecurityError::Decrypt)
    }

    pub fn decrypt_string(&self, envelope: &str, aad: &str) -> Result<String, SecurityError> {
        String::from_utf8(self.decrypt(envelope, aad)?).map_err(|_| SecurityError::Decrypt)
    }
}

/// Write a secret file atomically with mode 0600 (create-new semantics are
/// left to the caller; this overwrites via rename).
pub fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), SecurityError> {
    let dir = path
        .parent()
        .ok_or_else(|| SecurityError::InvalidKey("no parent dir".into()))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.tmp", random_token(6)));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Replace secret-looking substrings (`KEY=value` for sensitive keys, bearer
/// tokens, URL credentials) with `***` before text reaches logs.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if s.len() >= 4 {
            out = out.replace(s, "***");
        }
    }
    // user:pass@host in URLs
    let mut result = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(idx) = rest.find("://") {
        let (head, tail) = rest.split_at(idx + 3);
        result.push_str(head);
        let end = tail.find(['/', ' ', '\n', '"']).unwrap_or(tail.len());
        let authority = &tail[..end];
        if let Some(at) = authority.rfind('@') {
            result.push_str("***@");
            result.push_str(&authority[at + 1..]);
        } else {
            result.push_str(authority);
        }
        rest = &tail[end..];
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not-a-hash"));
        assert!(check_password_policy("short").is_err());
        assert!(check_password_policy("long enough password").is_ok());
    }

    #[test]
    fn secretbox_roundtrip_and_aad_binding() {
        let sb = SecretBox::from_key(&SecretBox::generate_key()).unwrap();
        let ct = sb.encrypt(b"s3cr3t", "env:app1:DB").unwrap();
        assert_eq!(sb.decrypt(&ct, "env:app1:DB").unwrap(), b"s3cr3t");
        assert!(sb.decrypt(&ct, "env:app2:DB").is_err());
        let other = SecretBox::from_key(&SecretBox::generate_key()).unwrap();
        assert!(other.decrypt(&ct, "env:app1:DB").is_err());
        // tamper
        let mut raw = URL_SAFE_NO_PAD.decode(&ct).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert!(
            sb.decrypt(&URL_SAFE_NO_PAD.encode(raw), "env:app1:DB")
                .is_err()
        );
        assert!(SecretBox::from_key(&[0u8; 16]).is_err());
    }

    #[test]
    fn hmac_webhook() {
        let sig = sign_hmac_sha256(b"k", b"body");
        assert!(verify_hmac_sha256(b"k", b"body", &sig));
        assert!(!verify_hmac_sha256(b"k", b"body2", &sig));
        assert!(!verify_hmac_sha256(b"k2", b"body", &sig));
        assert!(!verify_hmac_sha256(b"k", b"body", "sha1=abc"));
        assert!(!verify_hmac_sha256(b"k", b"body", "sha256=zz"));
    }

    #[test]
    fn secret_file_permissions() {
        let dir = std::env::temp_dir().join(format!("ambi-test-{}", random_token(6)));
        let p = dir.join("master.key");
        write_secret_file(&p, &SecretBox::generate_key()).unwrap();
        assert!(SecretBox::load(&p).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(SecretBox::load(&p).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn redaction() {
        let s = redact(
            "pull https://user:tok@ghcr.io/x with key abcd1234",
            &["abcd1234"],
        );
        assert_eq!(s, "pull https://***@ghcr.io/x with key ***");
    }

    #[test]
    fn tokens() {
        assert_ne!(random_token(32), random_token(32));
        assert_eq!(random_token(32).len(), 43);
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
    }
}
