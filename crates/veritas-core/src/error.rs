
#![forbid(unsafe_code)]
//! Shared error types for VERITAS-RS.

use thiserror::Error;

/// Result type used throughout VERITAS-RS.
pub type VeritasResult<T> = Result<T, VeritasError>;

/// Errors that can occur during machine learning verification.
#[derive(Debug, Error)]
pub enum VeritasError {
    /// Invalid or incomplete configuration.
    #[error("Invalid configuration: {0}")]
    InvalidConfiguration(String),

    /// Invalid input supplied to a verification algorithm.
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Numerical computation failed or produced invalid values.
    #[error("Numerical verification failed: {0}")]
    NumericalFailure(String),

    /// Data integrity verification failed.
    #[error("Data integrity failure: {0}")]
    DataIntegrityFailure(String),

    /// Artifact integrity verification failed.
    #[error("Artifact integrity failure: {0}")]
    ArtifactIntegrityFailure(String),

    /// A verification operation exceeded its allowed time.
    #[error("Verification timed out: {0}")]
    Timeout(String),

    /// An I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization or deserialization failed.
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// An unexpected internal failure occurred.
    #[error("Internal error: {0}")]
    Internal(String),
}

impl VeritasError {
    /// Returns a stable machine-readable error category.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "INVALID_CONFIGURATION",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::NumericalFailure(_) => "NUMERICAL_FAILURE",
            Self::DataIntegrityFailure(_) => "DATA_INTEGRITY_FAILURE",
            Self::ArtifactIntegrityFailure(_) => "ARTIFACT_INTEGRITY_FAILURE",
            Self::Timeout(_) => "TIMEOUT",
            Self::Io(_) => "IO_ERROR",
            Self::Serialization(_) => "SERIALIZATION_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }

    /// Indicates whether retrying the operation may be appropriate.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Timeout(_) | Self::Io(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        let error = VeritasError::InvalidInput("empty tensor".into());

        assert_eq!(error.code(), "INVALID_INPUT");
    }

    #[test]
    fn configuration_errors_are_not_retryable() {
        let error =
            VeritasError::InvalidConfiguration("missing threshold".into());

        assert!(!error.is_retryable());
    }

    #[test]
    fn timeout_errors_are_retryable() {
        let error = VeritasError::Timeout("operation exceeded limit".into());

        assert!(error.is_retryable());
    }
}
