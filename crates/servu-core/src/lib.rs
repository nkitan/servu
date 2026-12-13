//! Core primitives, error definitions, network helpers, variable interpolation,
//! and cache-line padded lock-free telemetry for the Servu engine.

pub mod error;
pub mod net;
pub mod proxy_protocol;
pub mod telemetry;
pub mod variables;

pub use error::{Result, ServuError};
