//! TLS certificate bundle parsing and validation (PEM chain + private key).
//!
//! Used by the control plane to validate ACME-issued and uploaded
//! certificates before storing them, and by the proxy to build the
//! `CertifiedKey` it serves. Parsing is done by rustls-pki-types and
//! x509-parser; nothing here implements X.509 or cryptography itself.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Upper bound on a PEM bundle, so an upload cannot exhaust memory.
pub const MAX_PEM_BYTES: usize = 256 * 1024;
/// Upper bound on certificates in one chain.
const MAX_CHAIN: usize = 10;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CertError {
    #[error("certificate bundle is too large")]
    TooLarge,
    #[error("no certificate found in PEM data")]
    NoCertificate,
    #[error("certificate chain is too long")]
    ChainTooLong,
    #[error("no private key found in PEM data")]
    NoKey,
    #[error("unsupported or invalid private key: {0}")]
    BadKey(String),
    #[error("certificate cannot be parsed: {0}")]
    BadCertificate(String),
    #[error("private key does not match the certificate")]
    KeyMismatch,
    #[error("certificate has no DNS names")]
    NoNames,
    #[error("certificate has expired")]
    Expired,
}

/// A validated certificate bundle.
pub struct ParsedCert {
    /// Lowercased DNS names from the subjectAltName extension (or the CN
    /// when no SAN is present). May contain `*.example.com` wildcards.
    pub names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub issuer: String,
    pub key: Arc<CertifiedKey>,
}

impl std::fmt::Debug for ParsedCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedCert")
            .field("names", &self.names)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// The installed process provider, or ring (Pingora's provider) if none is.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// Parse and validate a PEM certificate chain and private key.
///
/// Checks: both parse, the key matches the leaf certificate, the leaf has at
/// least one DNS name and (when `now` is given) has not expired.
pub fn parse_bundle(
    cert_pem: &str,
    key_pem: &str,
    now: Option<i64>,
) -> Result<ParsedCert, CertError> {
    if cert_pem.len() > MAX_PEM_BYTES || key_pem.len() > MAX_PEM_BYTES {
        return Err(CertError::TooLarge);
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .take(MAX_CHAIN + 1)
        .collect::<Result<_, _>>()
        .map_err(|e| CertError::BadCertificate(e.to_string()))?;
    if chain.is_empty() {
        return Err(CertError::NoCertificate);
    }
    if chain.len() > MAX_CHAIN {
        return Err(CertError::ChainTooLong);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => CertError::NoKey,
        other => CertError::BadKey(other.to_string()),
    })?;

    let (names, not_before, not_after, issuer) = leaf_info(&chain[0])?;
    if let Some(now) = now
        && not_after <= now
    {
        return Err(CertError::Expired);
    }
    let key = CertifiedKey::from_der(chain, key, &provider()).map_err(|e| match e {
        rustls::Error::InconsistentKeys(_) => CertError::KeyMismatch,
        other => CertError::BadKey(other.to_string()),
    })?;
    Ok(ParsedCert {
        names,
        not_before,
        not_after,
        issuer,
        key: Arc::new(key),
    })
}

fn leaf_info(der: &CertificateDer<'_>) -> Result<(Vec<String>, i64, i64, String), CertError> {
    let (_, cert) =
        X509Certificate::from_der(der).map_err(|e| CertError::BadCertificate(e.to_string()))?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::DNSName(d) = n {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                if !d.is_empty() && !names.contains(&d) {
                    names.push(d);
                }
            }
        }
    }
    if names.is_empty()
        && let Some(cn) = cert.subject().iter_common_name().next()
        && let Ok(cn) = cn.as_str()
        && cn.contains('.')
    {
        names.push(cn.trim_end_matches('.').to_ascii_lowercase());
    }
    if names.is_empty() {
        return Err(CertError::NoNames);
    }
    let v = cert.validity();
    Ok((
        names,
        v.not_before.timestamp(),
        v.not_after.timestamp(),
        cert.issuer().to_string(),
    ))
}

/// Whether a certificate name (`a.example.com` or `*.example.com`) covers
/// `host`. A wildcard covers exactly one extra label, as in RFC 6125.
pub fn name_covers(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => name == host,
    }
}

/// When to renew a certificate: one third of its lifetime before expiry,
/// but never earlier than 30 days before it (90-day certificates renew at
/// 30 days left, 45-day certificates at 15).
pub fn renew_at(not_before: i64, not_after: i64) -> i64 {
    let lifetime = (not_after - not_before).max(0);
    not_after - (lifetime / 3).min(30 * 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed(names: &[&str]) -> (String, String) {
        let ck = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    }

    #[test]
    fn parses_valid_bundle() {
        let (c, k) = self_signed(&["App.Example.com", "*.example.org"]);
        let p = parse_bundle(&c, &k, Some(0)).unwrap();
        assert_eq!(p.names, vec!["app.example.com", "*.example.org"]);
        assert!(p.not_after > p.not_before);
    }

    #[test]
    fn rejects_bad_input() {
        let (c, k) = self_signed(&["a.example.com"]);
        let (_, other_key) = self_signed(&["b.example.com"]);
        assert_eq!(
            parse_bundle(&c, &other_key, None).unwrap_err(),
            CertError::KeyMismatch
        );
        assert_eq!(
            parse_bundle("", &k, None).unwrap_err(),
            CertError::NoCertificate
        );
        assert_eq!(parse_bundle(&c, "", None).unwrap_err(), CertError::NoKey);
        assert_eq!(
            parse_bundle(&c, &k, Some(i64::MAX)).unwrap_err(),
            CertError::Expired
        );
        let huge = "x".repeat(MAX_PEM_BYTES + 1);
        assert_eq!(
            parse_bundle(&huge, &k, None).unwrap_err(),
            CertError::TooLarge
        );
    }

    #[test]
    fn wildcard_coverage() {
        assert!(name_covers("a.example.com", "a.example.com"));
        assert!(!name_covers("a.example.com", "b.example.com"));
        assert!(name_covers("*.example.com", "a.example.com"));
        assert!(!name_covers("*.example.com", "example.com"));
        assert!(!name_covers("*.example.com", "a.b.example.com"));
        assert!(!name_covers("*.example.com", ".example.com"));
    }

    #[test]
    fn renewal_window() {
        let day = 86_400;
        assert_eq!(renew_at(0, 90 * day), 60 * day);
        assert_eq!(renew_at(0, 45 * day), 30 * day);
        assert_eq!(renew_at(0, 365 * day), 335 * day);
    }
}
