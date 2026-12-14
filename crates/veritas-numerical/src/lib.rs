
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Numerical reliability verification for VERITAS-RS.
//!
//! This crate provides framework-independent tools for analyzing
//! numerical errors, floating-point stability, and computational
//! reliability in machine learning systems.
//!
//! The implementation operates on standard Rust numerical types
//! and does not require an external machine learning framework.

/// Numerical stability analysis.
pub mod stability;

pub use stability::{
    NumericalCheckConfig,
    NumericalCheckResult,
    NumericalIssue,
    NumericalStatistics,
    check_numerical_stability,
};
/// Numerically stable mathematical utilities.
pub mod stable_math;

pub use stable_math::{
    StableMathError,
    stable_l2_norm,
    stable_mean_absolute_error,
    stable_relative_l2_error,
};

/// Version of the numerical verification API.
pub const NUMERICAL_API_VERSION: u32 = 1;

/// Returns the numerical verification API version.
#[must_use]
pub const fn api_version() -> u32 {
    NUMERICAL_API_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_api_version() {
        assert_eq!(api_version(), 1);
    }
}
