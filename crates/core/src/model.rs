//! Shared domain model types and input validation.

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Label applied to every Docker resource AmbiDeploy creates.
pub const OWNER_LABEL: &str = "io.ambideploy.managed";
pub const APP_LABEL: &str = "io.ambideploy.app";
pub const DEPLOYMENT_LABEL: &str = "io.ambideploy.deployment";
/// Default Docker network that the proxy (in container installs) joins.
pub const INGRESS_NETWORK: &str = "ambideploy-ingress";

/// Deployment state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeploymentStatus {
    Queued,
    Preparing,
    Cloning,
    Building,
    Pulling,
    Starting,
    HealthCheck,
    RegisteringUpstream,
    SwitchingTraffic,
    DrainingOldUpstream,
    Success,
    Failed,
    Cancelled,
    RolledBack,
}

impl DeploymentStatus {
    pub const ALL: [Self; 14] = [
        Self::Queued,
        Self::Preparing,
        Self::Cloning,
        Self::Building,
        Self::Pulling,
        Self::Starting,
        Self::HealthCheck,
        Self::RegisteringUpstream,
        Self::SwitchingTraffic,
        Self::DrainingOldUpstream,
        Self::Success,
        Self::Failed,
        Self::Cancelled,
        Self::RolledBack,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "QUEUED",
            Self::Preparing => "PREPARING",
            Self::Cloning => "CLONING",
            Self::Building => "BUILDING",
            Self::Pulling => "PULLING",
            Self::Starting => "STARTING",
            Self::HealthCheck => "HEALTH_CHECK",
            Self::RegisteringUpstream => "REGISTERING_UPSTREAM",
            Self::SwitchingTraffic => "SWITCHING_TRAFFIC",
            Self::DrainingOldUpstream => "DRAINING_OLD_UPSTREAM",
            Self::Success => "SUCCESS",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
            Self::RolledBack => "ROLLED_BACK",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Success | Self::Failed | Self::Cancelled | Self::RolledBack
        )
    }

    fn rank(self) -> u8 {
        match self {
            Self::Queued => 0,
            Self::Preparing => 1,
            Self::Cloning => 2,
            Self::Building => 3,
            Self::Pulling => 4,
            Self::Starting => 5,
            Self::HealthCheck => 6,
            Self::RegisteringUpstream => 7,
            Self::SwitchingTraffic => 8,
            Self::DrainingOldUpstream => 9,
            Self::Success => 10,
            _ => u8::MAX,
        }
    }

    /// Valid transitions: forward through the pipeline (stages may be
    /// skipped), or from any non-terminal state into FAILED/CANCELLED.
    /// ROLLED_BACK is reachable from FAILED or from SUCCESS (manual rollback
    /// of a later deployment marks it superseded elsewhere).
    pub fn can_transition_to(self, next: Self) -> bool {
        if self.is_terminal() {
            return self == Self::Failed && next == Self::RolledBack;
        }
        match next {
            Self::Failed | Self::Cancelled => true,
            Self::RolledBack => false,
            _ => next.rank() > self.rank(),
        }
    }
}

impl std::fmt::Display for DeploymentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resource names (projects, applications): lowercase DNS-label style so
/// they are safe to embed in container names and Docker labels.
pub fn validate_resource_name(name: &str) -> Result<(), CoreError> {
    let ok = !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(CoreError::InvalidName(format!(
            "'{name}' must be 1-48 chars of a-z, 0-9 and '-', not starting or ending with '-'"
        )))
    }
}

/// Conservative Docker image reference validation (`[registry/]repo[:tag][@digest]`).
/// Rejects whitespace, shell metacharacters and option-looking values.
pub fn validate_image_ref(image: &str) -> Result<(), CoreError> {
    let err = |m: &str| Err(CoreError::InvalidImage(format!("'{image}': {m}")));
    if image.is_empty() || image.len() > 512 {
        return err("length must be 1..=512");
    }
    if image.starts_with('-') {
        return err("cannot start with '-'");
    }
    let (name, digest) = match image.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (image, None),
    };
    if let Some(d) = digest {
        let Some(hex) = d.strip_prefix("sha256:") else {
            return err("only sha256 digests are supported");
        };
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return err("digest must be sha256:<64 lowercase hex>");
        }
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'))
    {
        return err("contains invalid characters");
    }
    if name.contains("//") || name.starts_with('/') || name.ends_with('/') || name.ends_with(':') {
        return err("malformed repository path");
    }
    Ok(())
}

/// Environment variable keys: POSIX-style identifiers.
pub fn validate_env_key(key: &str) -> Result<(), CoreError> {
    let mut bytes = key.bytes();
    let ok = key.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(CoreError::InvalidEnv(format!(
            "'{key}' is not a valid variable name"
        )))
    }
}

pub fn validate_env_value(value: &str) -> Result<(), CoreError> {
    if value.len() > 32 * 1024 || value.contains('\0') {
        return Err(CoreError::InvalidEnv(
            "value too long or contains NUL".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_transitions() {
        use DeploymentStatus::*;
        assert!(Queued.can_transition_to(Preparing));
        assert!(Preparing.can_transition_to(Pulling)); // skipping clone/build
        assert!(!Starting.can_transition_to(Pulling)); // no going back
        assert!(HealthCheck.can_transition_to(Failed));
        assert!(Queued.can_transition_to(Cancelled));
        assert!(!Success.can_transition_to(Failed));
        assert!(Failed.can_transition_to(RolledBack));
        assert!(!Queued.can_transition_to(RolledBack));
        for s in DeploymentStatus::ALL {
            assert_eq!(DeploymentStatus::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn names() {
        assert!(validate_resource_name("my-app-1").is_ok());
        for bad in ["", "My", "-a", "a-", "a_b", "a b", &"a".repeat(49)] {
            assert!(validate_resource_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn images() {
        for ok in [
            "nginx",
            "nginx:1.27-alpine",
            "ghcr.io/org/app:v1.2.3",
            "localhost:5000/app",
            "traefik/whoami@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            assert!(validate_image_ref(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-v",
            "nginx;rm -rf /",
            "a b",
            "nginx@md5:abc",
            "a//b",
            "nginx:",
        ] {
            assert!(validate_image_ref(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn env() {
        assert!(validate_env_key("DATABASE_URL").is_ok());
        assert!(validate_env_key("_X1").is_ok());
        for bad in ["", "1A", "A-B", "A B", "A=B"] {
            assert!(validate_env_key(bad).is_err(), "{bad}");
        }
        assert!(validate_env_value("a\0b").is_err());
    }
}
