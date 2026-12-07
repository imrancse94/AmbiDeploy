//! Dynamic SNI certificate selection and ACME HTTP-01 responses.
//!
//! The certificate set is an immutable map behind an `ArcSwap`: the TLS
//! handshake path does one lock-free load and a hash lookup. Updates build a
//! complete new map (validating every certificate) and swap it in, so
//! connections in flight keep the certificate they started with and new
//! handshakes see the new one: hot replacement without a restart.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use ambideploy_core::tls::{TlsSnapshot, valid_challenge_token};

#[derive(Default)]
struct CertMap {
    /// Exact hostname -> certificate.
    exact: HashMap<String, (i64, Arc<CertifiedKey>)>,
    /// Wildcard parent (`example.com` for `*.example.com`) -> certificate.
    wildcard: HashMap<String, (i64, Arc<CertifiedKey>)>,
}

impl CertMap {
    fn insert(&mut self, name: &str, not_after: i64, key: &Arc<CertifiedKey>) {
        let (map, k) = match name.strip_prefix("*.") {
            Some(parent) => (&mut self.wildcard, parent),
            None => (&mut self.exact, name),
        };
        // Several certificates may cover a name (an upload and an ACME
        // certificate, or old and renewed): serve the longest-lived.
        match map.get(k) {
            Some((existing, _)) if *existing >= not_after => {}
            _ => {
                map.insert(k.to_string(), (not_after, key.clone()));
            }
        }
    }

    fn get(&self, host: &str) -> Option<&Arc<CertifiedKey>> {
        if let Some((_, k)) = self.exact.get(host) {
            return Some(k);
        }
        let (label, parent) = host.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.wildcard.get(parent).map(|(_, k)| k)
    }
}

#[derive(Default)]
pub struct CertStore {
    certs: ArcSwap<CertMap>,
    challenges: ArcSwap<HashMap<String, String>>,
    generation: AtomicU64,
    count: AtomicU64,
    pub handshakes_total: AtomicU64,
    pub unknown_sni_total: AtomicU64,
    pub rejected_total: AtomicU64,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("generation", &self.generation.load(Relaxed))
            .field("certificates", &self.count.load(Relaxed))
            .finish()
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl CertStore {
    /// Replace the certificate set and challenges. Invalid or expired
    /// certificates are skipped (and logged); the rest are served.
    pub fn apply(&self, snap: &TlsSnapshot) {
        let now = unix_now();
        let mut map = CertMap::default();
        let mut ok = 0u64;
        for c in &snap.certificates {
            match ambideploy_security::certs::parse_bundle(&c.cert_pem, &c.key_pem, Some(now)) {
                Ok(p) => {
                    for n in &p.names {
                        map.insert(n, p.not_after, &p.key);
                    }
                    ok += 1;
                }
                Err(e) => {
                    self.rejected_total.fetch_add(1, Relaxed);
                    tracing::error!(certificate = %c.id, error = %e, "skipping unusable certificate");
                }
            }
        }
        let challenges = snap
            .challenges
            .iter()
            .filter(|c| valid_challenge_token(&c.token))
            .map(|c| (c.token.clone(), c.key_authorization.clone()))
            .collect();
        self.certs.store(Arc::new(map));
        self.challenges.store(Arc::new(challenges));
        self.count.store(ok, Relaxed);
        self.generation.store(snap.generation, Relaxed);
        tracing::info!(
            generation = snap.generation,
            certificates = ok,
            challenges = snap.challenges.len(),
            "TLS configuration activated"
        );
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Relaxed)
    }

    pub fn certificate_count(&self) -> u64 {
        self.count.load(Relaxed)
    }

    pub fn lookup(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        self.certs.load().get(host).cloned()
    }

    /// Whether HTTPS can be served for `host` right now.
    pub fn has_cert(&self, host: &str) -> bool {
        self.certs.load().get(host).is_some()
    }

    pub fn challenge(&self, token: &str) -> Option<String> {
        self.challenges.load().get(token).cloned()
    }
}

/// rustls certificate resolver backed by the [`CertStore`].
#[derive(Debug)]
pub struct SniResolver(pub Arc<CertStore>);

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.handshakes_total.fetch_add(1, Relaxed);
        // No SNI (e.g. a bare IP) or an unknown name: no certificate, and
        // the handshake fails. Never fall back to another site's
        // certificate.
        let found = hello.server_name().and_then(|n| {
            let host = n.trim_end_matches('.').to_ascii_lowercase();
            self.0.lookup(&host)
        });
        if found.is_none() {
            self.0.unknown_sni_total.fetch_add(1, Relaxed);
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ambideploy_core::tls::{AcmeChallenge, TlsCertificate};

    fn cert(id: &str, names: &[&str]) -> TlsCertificate {
        let ck = rcgen::generate_simple_self_signed(
            names.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        TlsCertificate {
            id: id.into(),
            names: names.iter().map(|s| s.to_string()).collect(),
            cert_pem: ck.cert.pem(),
            key_pem: ck.signing_key.serialize_pem(),
            not_after: i64::MAX,
        }
    }

    #[test]
    fn selection_and_replacement() {
        let store = CertStore::default();
        let mut broken = cert("bad", &["bad.example.com"]);
        broken.key_pem = cert("x", &["x.example.com"]).key_pem;
        store.apply(&TlsSnapshot {
            generation: 7,
            certificates: vec![
                cert("a", &["a.example.com"]),
                cert("w", &["*.apps.example.com"]),
                broken,
            ],
            challenges: vec![
                AcmeChallenge {
                    token: "tok_abcdefghijklmnop".into(),
                    key_authorization: "tok.thumb".into(),
                },
                AcmeChallenge {
                    token: "../bad".into(),
                    key_authorization: "x".into(),
                },
            ],
        });
        assert_eq!(store.generation(), 7);
        assert_eq!(store.certificate_count(), 2);
        assert_eq!(store.rejected_total.load(Relaxed), 1);
        assert!(store.has_cert("a.example.com"));
        assert!(store.has_cert("one.apps.example.com"));
        assert!(!store.has_cert("apps.example.com"));
        assert!(!store.has_cert("a.b.apps.example.com"));
        assert!(!store.has_cert("bad.example.com"));
        assert_eq!(
            store.challenge("tok_abcdefghijklmnop").as_deref(),
            Some("tok.thumb")
        );
        assert!(store.challenge("../bad").is_none());

        let before = store.lookup("a.example.com").unwrap();
        store.apply(&TlsSnapshot {
            generation: 8,
            certificates: vec![cert("a2", &["a.example.com"])],
            challenges: vec![],
        });
        let after = store.lookup("a.example.com").unwrap();
        assert!(
            !Arc::ptr_eq(&before, &after),
            "certificate was hot-replaced"
        );
        assert!(!store.has_cert("one.apps.example.com"));
        assert!(store.challenge("tok_abcdefghijklmnop").is_none());
    }
}
