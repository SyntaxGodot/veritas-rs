
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Experiment reproducibility verification for VERITAS-RS.
//!
//! This crate provides tools for recording and comparing execution
//! environment metadata to support reproducible machine learning
//! experiments.
//!
//! Environment similarity alone does not guarantee identical results.
//! Reproducibility also depends on data, code, dependencies,
//! hardware behavior, random seeds, and execution determinism.

/// Environment metadata and compatibility analysis.
pub mod environment;

pub use environment::{
    EnvironmentFingerprint,
    EnvironmentMetadata,
    EnvironmentMismatch,
    EnvironmentReport,
    compare_environments,
};

/// Version of the reproducibility verification API.
pub const REPRODUCIBILITY_API_VERSION: u32 = 1;

/// Returns the reproducibility verification API version.
#[must_use]
pub const fn api_version() -> u32 {
    REPRODUCIBILITY_API_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_api_version() {
        assert_eq!(api_version(), 1);
    }
}
