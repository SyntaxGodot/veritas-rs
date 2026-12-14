
#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Metamorphic testing for VERITAS-RS.
//!
//! This crate provides framework-independent abstractions for
//! testing expected relationships between model outputs after
//! transformations of model inputs.
//!
//! Metamorphic testing is useful when exact expected outputs
//! are unavailable, but relationships between outputs can
//! still be specified and evaluated.

/// Input transformations and expected output relations.
pub mod transformation;

pub use transformation::{
    MetamorphicCheckConfig,
    MetamorphicCheckResult,
    MetamorphicIssue,
    MetamorphicRelation,
    check_metamorphic_relation,
};

/// Version of the metamorphic testing API.
pub const METAMORPHIC_API_VERSION: u32 = 1;

/// Returns the metamorphic testing API version.
#[must_use]
pub const fn api_version() -> u32 {
    METAMORPHIC_API_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_api_version() {
        assert_eq!(api_version(), 1);
    }
}
