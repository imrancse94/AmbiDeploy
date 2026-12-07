use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid domain: {0}")]
    InvalidDomain(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid upstream: {0}")]
    InvalidUpstream(String),
    #[error("route conflict: {0}")]
    RouteConflict(String),
    #[error("invalid name: {0}")]
    InvalidName(String),
    #[error("invalid image reference: {0}")]
    InvalidImage(String),
    #[error("invalid environment variable: {0}")]
    InvalidEnv(String),
    #[error("invalid route setting: {0}")]
    InvalidRouteSetting(String),
    #[error("invalid source: {0}")]
    InvalidSource(String),
}
