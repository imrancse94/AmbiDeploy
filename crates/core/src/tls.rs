//! TLS material sent from the control plane to the proxy.
//!
//! Travels only over the authenticated local route-sync socket. Private keys
//! are redacted from `Debug` output so they never reach logs.

use serde::{Deserialize, Serialize};

/// One certificate the proxy may serve, chosen by SNI.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsCertificate {
    pub id: String,
    /// DNS names covered (may include `*.example.com`).
    pub names: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub not_after: i64,
}

impl std::fmt::Debug for TlsCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsCertificate")
            .field("id", &self.id)
            .field("names", &self.names)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// A pending ACME HTTP-01 challenge response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcmeChallenge {
    pub token: String,
    pub key_authorization: String,
}

/// The complete TLS state. `generation` changes whenever anything in it
/// changes; the proxy long-polls for a generation different from its own.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct TlsSnapshot {
    pub generation: u64,
    pub certificates: Vec<TlsCertificate>,
    #[serde(default)]
    pub challenges: Vec<AcmeChallenge>,
}

/// ACME tokens are base64url (RFC 8555 section 8.3); anything else is not a
/// token and must never be looked up or echoed.
pub fn valid_challenge_token(t: &str) -> bool {
    (16..=128).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_redaction() {
        assert!(valid_challenge_token(
            "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"
        ));
        assert!(!valid_challenge_token("../../etc/passwd"));
        assert!(!valid_challenge_token("short"));
        let c = TlsCertificate {
            id: "c1".into(),
            names: vec!["a.example.com".into()],
            cert_pem: "CERT".into(),
            key_pem: "SECRET-KEY".into(),
            not_after: 1,
        };
        assert!(!format!("{c:?}").contains("SECRET-KEY"));
    }
}
