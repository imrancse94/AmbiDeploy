//! AmbiDeploy core: domain model, validation and the routing table shared by
//! the control plane, the privileged worker and the Pingora proxy.

pub mod compose;
pub mod config;
pub mod dbengine;
pub mod domain;
pub mod error;
pub mod ipnet;
pub mod model;
pub mod routing;
pub mod selfupdate;
pub mod source;
pub mod tls;
pub mod worker_api;

pub use error::CoreError;

/// The release version. Release builds may set `AMBIDEPLOY_BUILD_VERSION`
/// (for example `0.2.0-rc.1`); otherwise the crate version is used.
pub const VERSION: &str = match option_env!("AMBIDEPLOY_BUILD_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};
#[cfg(feature = "ipc")]
pub mod ipc;
