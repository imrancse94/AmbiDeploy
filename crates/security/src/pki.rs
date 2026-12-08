//! The private certificate authority for agent connections.
//!
//! It signs only two things: the agent listener's server certificate and
//! one client certificate per enrolled agent. Agent keys are generated on
//! the agent and never sent anywhere.

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::SecurityError;

pub const AGENT_CERT_DAYS: i64 = 365;
const SERVER_CERT_DAYS: i64 = 825;
const CA_DAYS: i64 = 3650;

pub struct KeyAndCert {
    pub cert_pem: String,
    pub key_pem: String,
}

fn fail(e: impl std::fmt::Display) -> SecurityError {
    SecurityError::InvalidKey(format!("certificate: {e}"))
}

fn params(
    common_name: &str,
    names: Vec<String>,
    days: i64,
) -> Result<CertificateParams, SecurityError> {
    let mut p = CertificateParams::new(names).map_err(fail)?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    p.distinguished_name = dn;
    let now = std::time::SystemTime::now();
    let day = std::time::Duration::from_secs(86_400);
    // A day of slack for agents whose clocks run behind.
    p.not_before = (now - day).into();
    p.not_after = (now + day * u32::try_from(days).unwrap_or(1)).into();
    Ok(p)
}

fn ca_params() -> Result<CertificateParams, SecurityError> {
    let mut p = params("AmbiDeploy agent CA", Vec::new(), CA_DAYS)?;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    Ok(p)
}

pub fn generate_ca() -> Result<KeyAndCert, SecurityError> {
    let key = KeyPair::generate().map_err(fail)?;
    let cert = ca_params()?.self_signed(&key).map_err(fail)?;
    Ok(KeyAndCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

fn issuer(ca_key_pem: &str) -> Result<Issuer<'static, KeyPair>, SecurityError> {
    let key = KeyPair::from_pem(ca_key_pem).map_err(fail)?;
    Ok(Issuer::new(ca_params()?, key))
}

/// The listener's certificate for `host` (a DNS name or IP address).
pub fn server_certificate(ca_key_pem: &str, host: &str) -> Result<KeyAndCert, SecurityError> {
    let mut p = params(host, vec![host.to_string()], SERVER_CERT_DAYS)?;
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().map_err(fail)?;
    let cert = p.signed_by(&key, &issuer(ca_key_pem)?).map_err(fail)?;
    Ok(KeyAndCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// A client certificate for the public key in `csr_pem`. Nothing else is
/// taken from the request: names, usage and lifetime are set here.
pub fn sign_agent(
    ca_key_pem: &str,
    csr_pem: &str,
    server_id: &str,
) -> Result<String, SecurityError> {
    let csr = CertificateSigningRequestParams::from_pem(csr_pem).map_err(fail)?;
    let mut p = params(server_id, Vec::new(), AGENT_CERT_DAYS)?;
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    Ok(p.signed_by(&csr.public_key, &issuer(ca_key_pem)?)
        .map_err(fail)?
        .pem())
}

/// A certificate nothing else vouches for, for the dashboard's own listener.
pub fn self_signed(names: Vec<String>) -> Result<KeyAndCert, SecurityError> {
    let mut p = params("AmbiDeploy dashboard", names, CA_DAYS)?;
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().map_err(fail)?;
    let cert = p.self_signed(&key).map_err(fail)?;
    Ok(KeyAndCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

/// A new agent key and the signing request for it: `(key_pem, csr_pem)`.
pub fn agent_request() -> Result<(String, String), SecurityError> {
    let key = KeyPair::generate().map_err(fail)?;
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .map_err(fail)?
        .pem()
        .map_err(fail)?;
    Ok((key.serialize_pem(), csr))
}

/// SHA-256 of a PEM certificate's DER encoding.
pub fn fingerprint(cert_pem: &str) -> Result<String, SecurityError> {
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(fail)?;
    Ok(crate::sha256_hex(&der))
}
