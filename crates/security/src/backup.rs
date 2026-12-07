//! Encrypted backup files.
//!
//! Layout:
//!
//! ```text
//! "AMBIBAK1"                      magic
//! u32 BE  header length, header   JSON metadata, readable without the key
//! u8      kdf                     1 = master key (HKDF), 2 = passphrase (Argon2id)
//! [16]    salt                    per-file key derivation salt
//! [7]     nonce prefix
//! records: u8 last-flag, u32 BE length, AES-256-GCM ciphertext
//! ```
//!
//! Records use the STREAM construction (`aead::stream`, big-endian 32-bit
//! counter with a last-block flag in the nonce), so reordering, dropping or
//! truncating records fails authentication, and a reader only reports
//! success after the authenticated final record. Every record is bound to
//! the preamble (header, kdf, salt) through its associated data.

use aes_gcm::aead::stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::aead::{KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::SecurityError;

pub const MAGIC: &[u8; 8] = b"AMBIBAK1";
/// Plaintext bytes per record.
pub const CHUNK: usize = 64 * 1024;
const MAX_HEADER: usize = 64 * 1024;
const MAX_RECORD: usize = CHUNK + 16;
const SALT_LEN: usize = 16;
const PREFIX_LEN: usize = 7;
const KDF_MASTER: u8 = 1;
const KDF_PASSPHRASE: u8 = 2;

/// The secret a backup is encrypted with.
#[derive(Clone)]
pub enum BackupSecret {
    /// Derived from the installation master key (`SecretBox::backup_secret`).
    Master([u8; 32]),
    /// A user passphrase (portable backups that include the master key).
    Passphrase(String),
}

impl std::fmt::Debug for BackupSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Master(_) => "BackupSecret::Master(<redacted>)",
            Self::Passphrase(_) => "BackupSecret::Passphrase(<redacted>)",
        })
    }
}

impl BackupSecret {
    fn kdf(&self) -> u8 {
        match self {
            Self::Master(_) => KDF_MASTER,
            Self::Passphrase(_) => KDF_PASSPHRASE,
        }
    }

    fn file_key(&self, salt: &[u8]) -> Result<[u8; 32], SecurityError> {
        let mut key = [0u8; 32];
        match self {
            Self::Master(root) => {
                hkdf::Hkdf::<Sha256>::new(Some(salt), root)
                    .expand(b"ambideploy/backup/file", &mut key)
                    .map_err(|_| SecurityError::Encrypt)?;
            }
            Self::Passphrase(p) => {
                if p.len() < 12 {
                    return Err(SecurityError::InvalidKey(
                        "backup passphrases must be at least 12 characters".into(),
                    ));
                }
                let params = argon2::Params::new(64 * 1024, 3, 1, Some(32))
                    .map_err(|e| SecurityError::InvalidKey(e.to_string()))?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(p.as_bytes(), salt, &mut key)
                    .map_err(|e| SecurityError::InvalidKey(e.to_string()))?;
            }
        }
        Ok(key)
    }
}

/// Root key for master-key backups, derived from the master key.
pub(crate) fn master_backup_root(master: &[u8]) -> [u8; 32] {
    let mut root = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, master)
        .expand(b"ambideploy/backup/v1", &mut root)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    root
}

fn aad_of(preamble: &[u8]) -> [u8; 32] {
    Sha256::digest(preamble).into()
}

/// Incremental encryptor: feed plaintext, write the returned bytes.
pub struct BackupWriter {
    enc: Option<EncryptorBE32<Aes256Gcm>>,
    aad: [u8; 32],
    buf: Vec<u8>,
}

impl BackupWriter {
    /// Returns the writer and the file preamble to write first.
    pub fn new(secret: &BackupSecret, header: &[u8]) -> Result<(Self, Vec<u8>), SecurityError> {
        if header.len() > MAX_HEADER {
            return Err(SecurityError::Encrypt);
        }
        let mut salt = [0u8; SALT_LEN];
        let mut prefix = [0u8; PREFIX_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut prefix);
        let mut pre = Vec::with_capacity(8 + 4 + header.len() + 1 + SALT_LEN + PREFIX_LEN);
        pre.extend_from_slice(MAGIC);
        pre.extend_from_slice(&(header.len() as u32).to_be_bytes());
        pre.extend_from_slice(header);
        pre.push(secret.kdf());
        pre.extend_from_slice(&salt);
        pre.extend_from_slice(&prefix);
        let key = secret.file_key(&salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let enc = EncryptorBE32::from_aead(cipher, (&prefix).into());
        Ok((
            Self {
                enc: Some(enc),
                aad: aad_of(&pre),
                buf: Vec::with_capacity(CHUNK),
            },
            pre,
        ))
    }

    /// Encrypt `data`; returns zero or more complete records.
    pub fn update(&mut self, mut data: &[u8]) -> Result<Vec<u8>, SecurityError> {
        let mut out = Vec::new();
        while !data.is_empty() {
            // A full chunk stays buffered until more data arrives, so the
            // final record is never empty unless the whole stream is.
            if self.buf.len() == CHUNK {
                self.flush_record(&mut out)?;
            }
            let take = (CHUNK - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(out)
    }

    fn flush_record(&mut self, out: &mut Vec<u8>) -> Result<(), SecurityError> {
        let enc = self.enc.as_mut().ok_or(SecurityError::Encrypt)?;
        let ct = enc
            .encrypt_next(Payload {
                msg: &self.buf,
                aad: &self.aad,
            })
            .map_err(|_| SecurityError::Encrypt)?;
        out.push(0);
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        self.buf.clear();
        Ok(())
    }

    /// Encrypt the remaining data as the authenticated final record.
    pub fn finish(mut self) -> Result<Vec<u8>, SecurityError> {
        let enc = self.enc.take().ok_or(SecurityError::Encrypt)?;
        let ct = enc
            .encrypt_last(Payload {
                msg: &self.buf,
                aad: &self.aad,
            })
            .map_err(|_| SecurityError::Encrypt)?;
        let mut out = Vec::with_capacity(ct.len() + 5);
        out.push(1);
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

/// Parse the preamble: `(header, kdf is passphrase, preamble length)`, or
/// `None` if more bytes are needed.
fn parse_preamble(b: &[u8]) -> Result<Option<(Vec<u8>, u8, usize)>, SecurityError> {
    if b.len() < 12 {
        return Ok(None);
    }
    if &b[..8] != MAGIC {
        return Err(SecurityError::InvalidKey(
            "not an AmbiDeploy backup file".into(),
        ));
    }
    let hlen = u32::from_be_bytes([b[8], b[9], b[10], b[11]]) as usize;
    if hlen > MAX_HEADER {
        return Err(SecurityError::Decrypt);
    }
    let total = 12 + hlen + 1 + SALT_LEN + PREFIX_LEN;
    if b.len() < total {
        return Ok(None);
    }
    let kdf = b[12 + hlen];
    if kdf != KDF_MASTER && kdf != KDF_PASSPHRASE {
        return Err(SecurityError::Decrypt);
    }
    Ok(Some((b[12..12 + hlen].to_vec(), kdf, total)))
}

/// Read the unencrypted header of a backup file (for previews).
pub fn read_header(path: &std::path::Path) -> Result<(Vec<u8>, bool), SecurityError> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let Some((h, kdf, _)) = parse_preamble(&buf)? {
            return Ok((h, kdf == KDF_PASSPHRASE));
        }
        let n = f.read(&mut chunk)?;
        if n == 0 || buf.len() > MAX_HEADER + 64 {
            return Err(SecurityError::Decrypt);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Incremental decryptor: push file bytes, receive authenticated plaintext.
pub struct BackupReader {
    secret: BackupSecret,
    buf: Vec<u8>,
    dec: Option<DecryptorBE32<Aes256Gcm>>,
    aad: [u8; 32],
    header: Option<Vec<u8>>,
    done: bool,
}

impl BackupReader {
    pub fn new(secret: BackupSecret) -> Self {
        Self {
            secret,
            buf: Vec::new(),
            dec: None,
            aad: [0; 32],
            header: None,
            done: false,
        }
    }

    /// The header, once the preamble has been read.
    pub fn header(&self) -> Option<&[u8]> {
        self.header.as_deref()
    }

    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, SecurityError> {
        if self.done && !data.is_empty() {
            return Err(SecurityError::Decrypt);
        }
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        if self.dec.is_none() {
            let Some((header, kdf, len)) = parse_preamble(&self.buf)? else {
                return Ok(out);
            };
            if kdf != self.secret.kdf() {
                return Err(SecurityError::InvalidKey(if kdf == KDF_PASSPHRASE {
                    "this backup is protected by a passphrase".into()
                } else {
                    "this backup is encrypted with an installation master key".into()
                }));
            }
            let salt = &self.buf[len - SALT_LEN - PREFIX_LEN..len - PREFIX_LEN];
            let prefix = &self.buf[len - PREFIX_LEN..len];
            let key = self.secret.file_key(salt)?;
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
            self.dec = Some(DecryptorBE32::from_aead(cipher, prefix.into()));
            self.aad = aad_of(&self.buf[..len]);
            self.header = Some(header);
            self.buf.drain(..len);
        }
        loop {
            if self.done {
                if !self.buf.is_empty() {
                    return Err(SecurityError::Decrypt);
                }
                return Ok(out);
            }
            if self.buf.len() < 5 {
                return Ok(out);
            }
            let last = match self.buf[0] {
                0 => false,
                1 => true,
                _ => return Err(SecurityError::Decrypt),
            };
            let len =
                u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if !(16..=MAX_RECORD).contains(&len) {
                return Err(SecurityError::Decrypt);
            }
            if self.buf.len() < 5 + len {
                return Ok(out);
            }
            let payload = Payload {
                msg: &self.buf[5..5 + len],
                aad: &self.aad,
            };
            let pt = if last {
                let dec = self.dec.take().ok_or(SecurityError::Decrypt)?;
                self.done = true;
                dec.decrypt_last(payload)
            } else {
                self.dec
                    .as_mut()
                    .ok_or(SecurityError::Decrypt)?
                    .decrypt_next(payload)
            }
            .map_err(|_| SecurityError::Decrypt)?;
            out.extend_from_slice(&pt);
            self.buf.drain(..5 + len);
        }
    }

    /// Succeeds only if the authenticated final record was read and nothing
    /// follows it.
    pub fn finish(self) -> Result<(), SecurityError> {
        if self.done && self.buf.is_empty() {
            Ok(())
        } else {
            Err(SecurityError::InvalidKey(
                "the backup is incomplete (truncated)".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(secret: &BackupSecret, data: &[u8], piece: usize) -> Vec<u8> {
        let (mut w, mut file) = BackupWriter::new(secret, br#"{"kind":"test"}"#).unwrap();
        for c in data.chunks(piece.max(1)) {
            file.extend(w.update(c).unwrap());
        }
        file.extend(w.finish().unwrap());
        file
    }

    fn decrypt(secret: &BackupSecret, file: &[u8], piece: usize) -> Result<Vec<u8>, SecurityError> {
        let mut r = BackupReader::new(secret.clone());
        let mut out = Vec::new();
        for c in file.chunks(piece) {
            out.extend(r.push(c)?);
        }
        assert_eq!(r.header(), Some(&br#"{"kind":"test"}"#[..]));
        r.finish()?;
        Ok(out)
    }

    #[test]
    fn roundtrips_and_rejects_tampering() {
        let secret = BackupSecret::Master(master_backup_root(&[7u8; 32]));
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 17] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
            let file = roundtrip(&secret, &data, 10_000);
            assert_eq!(decrypt(&secret, &file, 4096).unwrap(), data, "size {size}");
            assert_eq!(decrypt(&secret, &file, 1).unwrap(), data);
        }
        let data = vec![5u8; 3 * CHUNK];
        let file = roundtrip(&secret, &data, 1000);

        // truncation at any record boundary or mid-record
        for cut in [file.len() - 1, file.len() - CHUNK - 21, 60] {
            assert!(decrypt(&secret, &file[..cut], 777).is_err(), "cut {cut}");
        }
        // trailing garbage
        let mut extra = file.clone();
        extra.push(0);
        assert!(decrypt(&secret, &extra, 777).is_err());
        // bit flips in header, ciphertext, last-flag
        for pos in [14, 60, file.len() - 5] {
            let mut t = file.clone();
            t[pos] ^= 1;
            assert!(decrypt(&secret, &t, 4096).is_err(), "flip {pos}");
        }
        // marking the first record as last
        let pre = 12 + 15 + 1 + SALT_LEN + PREFIX_LEN;
        let mut t = file.clone();
        t[pre] = 1;
        assert!(decrypt(&secret, &t, 4096).is_err());
        // wrong key
        let other = BackupSecret::Master(master_backup_root(&[8u8; 32]));
        assert!(decrypt(&other, &file, 4096).is_err());
        // two files of the same data differ (random salt and nonce)
        assert_ne!(file, roundtrip(&secret, &data, 1000));
    }

    #[test]
    fn passphrase_files() {
        let secret = BackupSecret::Passphrase("correct horse battery".into());
        let file = roundtrip(&secret, b"hello", 2);
        assert_eq!(decrypt(&secret, &file, 9).unwrap(), b"hello");
        let wrong = BackupSecret::Passphrase("incorrect horse battery".into());
        assert!(decrypt(&wrong, &file, 9).is_err());
        let master = BackupSecret::Master([1; 32]);
        let err = decrypt(&master, &file, 9).unwrap_err().to_string();
        assert!(err.contains("passphrase"), "{err}");
        assert!(BackupWriter::new(&BackupSecret::Passphrase("short".into()), b"{}").is_err());

        let dir = std::env::temp_dir().join(format!("ambi-bk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f.ambibak");
        std::fs::write(&p, &file).unwrap();
        let (h, pass) = read_header(&p).unwrap();
        assert_eq!(h, br#"{"kind":"test"}"#);
        assert!(pass);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
