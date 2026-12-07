//! Hostname normalization and validation (IDNA aware).

use crate::error::CoreError;

/// Maximum length of a fully qualified domain name in ASCII form.
const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// A normalized hostname pattern used for routing.
///
/// Either an exact hostname (`api.example.com`) or an explicit single-label
/// wildcard (`*.example.com`). Always lowercase ASCII (punycode for IDN).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HostPattern {
    Exact(String),
    /// Stores the suffix without the leading `*.`, e.g. `example.com`.
    Wildcard(String),
}

impl HostPattern {
    pub fn parse(input: &str) -> Result<Self, CoreError> {
        let trimmed = input.trim();
        if let Some(rest) = trimmed.strip_prefix("*.") {
            let suffix = normalize_hostname(rest)?;
            if !suffix.contains('.') {
                // `*.com` style patterns would capture a whole TLD.
                return Err(CoreError::InvalidDomain(format!(
                    "wildcard suffix '{suffix}' must contain at least two labels"
                )));
            }
            Ok(Self::Wildcard(suffix))
        } else if trimmed.contains('*') {
            Err(CoreError::InvalidDomain(
                "wildcards are only allowed as the full leftmost label ('*.example.com')".into(),
            ))
        } else {
            Ok(Self::Exact(normalize_hostname(trimmed)?))
        }
    }

    pub fn as_string(&self) -> String {
        match self {
            Self::Exact(h) => h.clone(),
            Self::Wildcard(s) => format!("*.{s}"),
        }
    }
}

impl std::fmt::Display for HostPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_string())
    }
}

/// Normalize a hostname: trim, drop a trailing dot, convert IDN to punycode,
/// lowercase, and validate every label. Rejects ports, IP literals, and
/// anything that is not a syntactically valid DNS name.
pub fn normalize_hostname(input: &str) -> Result<String, CoreError> {
    let s = input.trim();
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.is_empty() {
        return Err(CoreError::InvalidDomain("empty hostname".into()));
    }
    if s.contains(':') || s.contains('/') || s.contains('@') || s.contains(' ') {
        return Err(CoreError::InvalidDomain(format!(
            "hostname '{s}' contains forbidden characters"
        )));
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Err(CoreError::InvalidDomain(
            "IP addresses cannot be used as route domains".into(),
        ));
    }
    let ascii = idna::domain_to_ascii(s)
        .map_err(|_| CoreError::InvalidDomain(format!("hostname '{s}' is not valid IDNA")))?
        .to_ascii_lowercase();
    if ascii.is_empty() || ascii.len() > MAX_DOMAIN_LEN {
        return Err(CoreError::InvalidDomain(format!(
            "hostname length must be 1..={MAX_DOMAIN_LEN}"
        )));
    }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(CoreError::InvalidDomain(format!(
                "label '{label}' must be 1..={MAX_LABEL_LEN} characters"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(CoreError::InvalidDomain(format!(
                "label '{label}' cannot start or end with '-'"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CoreError::InvalidDomain(format!(
                "label '{label}' contains invalid characters"
            )));
        }
    }
    // An all-numeric TLD is not a valid hostname (and avoids IPv4 look-alikes).
    if ascii
        .rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CoreError::InvalidDomain(
            "top-level label cannot be numeric".into(),
        ));
    }
    Ok(ascii)
}

/// Normalize an incoming `Host` header / SNI value for lookup. Strips an
/// optional port. Returns `None` for anything that cannot be a routable name;
/// the proxy then answers with the safe default response.
pub fn normalize_request_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_DOMAIN_LEN + 6 {
        return None;
    }
    // Bracketed IPv6 literal: never routable by name.
    if raw.starts_with('[') {
        return None;
    }
    let host = match raw.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() => h,
        Some(_) => return None,
        None => raw,
    };
    normalize_hostname(host).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(
            normalize_hostname("API.Example.COM.").unwrap(),
            "api.example.com"
        );
    }

    #[test]
    fn converts_idn_to_punycode() {
        assert_eq!(
            normalize_hostname("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn rejects_bad_hostnames() {
        for bad in [
            "",
            "-a.com",
            "a-.com",
            "a..com",
            "a.com:80",
            "1.2.3.4",
            "exa mple.com",
            "foo@bar.com",
            "a.123",
            &"a".repeat(64),
        ] {
            assert!(normalize_hostname(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn parses_patterns() {
        assert_eq!(
            HostPattern::parse("*.Example.com").unwrap(),
            HostPattern::Wildcard("example.com".into())
        );
        assert!(HostPattern::parse("*.com").is_err());
        assert!(HostPattern::parse("a.*.com").is_err());
        assert!(HostPattern::parse("**.a.com").is_err());
    }

    #[test]
    fn request_host_strips_port() {
        assert_eq!(
            normalize_request_host("App.example.com:8080").as_deref(),
            Some("app.example.com")
        );
        assert_eq!(normalize_request_host("[::1]:80"), None);
        assert_eq!(normalize_request_host("evil.com:abc"), None);
        assert_eq!(normalize_request_host("127.0.0.1"), None);
    }
}
