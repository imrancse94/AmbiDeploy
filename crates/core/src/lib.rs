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
pub mod source;
pub mod tls;
pub mod worker_api;

pub use error::CoreError;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(feature = "ipc")]
pub mod ipc;
