
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Distribution drift detection for VERITAS-RS.
//!
//! This crate provides statistical tools for identifying changes
//! between reference and observed data distributions.
//!
//! Drift detection does not automatically establish model
//! degradation. It identifies distributional changes that
//! may require further investigation.

/// Statistical drift detection algorithms.
pub mod detector;

pub use detector::{
    DriftCheckConfig,
    DriftCheckResult,
    DriftIssue,
    DriftStatistics,
    DriftStatus,
    detect_drift,
};

/// Version of the drift detection API.
pub const DRIFT_API_VERSION: u32 = 1;

/// Returns the drift detection API version.
#[must_use]
pub const fn api_version() -> u32 {
    DRIFT_API_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_api_version() {
        assert_eq!(api_version(), 1);
    }
}
