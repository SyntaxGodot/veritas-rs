
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Gradient integrity verification for VERITAS-RS.
//!
//! This crate provides numerical checks for gradients produced
//! by machine learning models and optimization algorithms.
//!
//! The implementation is framework-independent and operates
//! on ordinary Rust slices.

pub mod checks;

pub use checks::{
    GradientCheckConfig,
    GradientCheckResult,
    GradientIssue,
    GradientStatistics,
    check_gradient,
};

/// Version of the gradient verification API.
pub const GRADIENT_API_VERSION: u32 = 1;

/// Returns the gradient API version.
#[must_use]
pub const fn api_version() -> u32 {
    GRADIENT_API_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_api_version() {
        assert_eq!(api_version(), 1);
    }
}
