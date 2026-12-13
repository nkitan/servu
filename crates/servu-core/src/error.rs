//! Core errors for the Servu engine.

use std::path::PathBuf;
use thiserror::Error;

/// Unified result alias for Servu operations.
pub type Result<T> = std::result::Result<T, ServuError>;

/// Categorized errors produced across Servu subsystems.
#[derive(Debug, Error)]
pub enum ServuError {
    #[error("configuration syntax error in {file}:{line}:{column}: {message}")]
    ConfigSyntax {
        file: PathBuf,
        line: usize,
        column: usize,
        message: String,
    },

    #[error("configuration directive error in {file}:{line}: {message}")]
    ConfigDirective {
        file: PathBuf,
        line: usize,
        message: String,
    },

    #[error("configuration validation error: {0}")]
    ConfigValidation(String),

    #[error("cyclic configuration include detected while loading {0}")]
    CyclicInclude(PathBuf),

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("upstream error ({upstream}): {message}")]
    Upstream { upstream: String, message: String },

    #[error("circuit breaker open for cluster '{0}'")]
    CircuitBreakerOpen(String),

    #[error("security policy error: {0}")]
    Security(String),

    #[error("cache subsystem error: {0}")]
    Cache(String),

    #[error("stream proxy error: {0}")]
    Stream(String),

    #[error("process control error: {0}")]
    Process(String),
}

impl ServuError {
    /// Attach human-readable context to a `std::io::Error`.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
