//! Policy rules for verifying archive content integrity.
//!
//! Integrity verification establishes whether archive bytes match their
//! declared digest. It does not establish who created or signed the archive.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Supported digest algorithms for archive integrity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityDigestAlgorithm {
    Sha256,
    Blake3,
}

impl IntegrityDigestAlgorithm {
    /// Returns the stable external identifier for this algorithm.
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    /// Returns the digest size in bytes.
    pub const fn digest_length(self) -> usize {
        match self {
            Self::Sha256 | Self::Blake3 => 32,
        }
    }
}

/// Policy governing archive digest verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveIntegrityPolicy {
    /// Algorithms accepted when validating archive digests.
    pub allowed_algorithms: BTreeSet<IntegrityDigestAlgorithm>,

    /// Algorithms that must be present in an archive manifest.
    pub required_algorithms: BTreeSet<IntegrityDigestAlgorithm>,

    /// Reject archives that do not contain any supported digest.
    pub require_digest: bool,

    /// Reject archives when a declared digest does not match the content.
    pub reject_digest_mismatch: bool,

    /// Reject unknown digest algorithm identifiers.
    pub reject_unknown_algorithms: bool,

    /// Maximum archive size accepted for integrity verification.
    pub maximum_archive_size_bytes: u64,
}

impl Default for ArchiveIntegrityPolicy {
    fn default() -> Self {
        let allowed_algorithms = [
            IntegrityDigestAlgorithm::Sha256,
            IntegrityDigestAlgorithm::Blake3,
        ]
        .into_iter()
        .collect();

        let required_algorithms = [IntegrityDigestAlgorithm::Sha256]
            .into_iter()
            .collect();

        Self {
            allowed_algorithms,
            required_algorithms,
            require_digest: true,
            reject_digest_mismatch: true,
            reject_unknown_algorithms: true,
            maximum_archive_size_bytes: 10 * 1024 * 1024 * 1024,
        }
    }
}

impl ArchiveIntegrityPolicy {
    /// Creates a policy with explicit algorithm requirements.
    pub fn new(
        allowed_algorithms: BTreeSet<IntegrityDigestAlgorithm>,
        required_algorithms: BTreeSet<IntegrityDigestAlgorithm>,
        maximum_archive_size_bytes: u64,
    ) -> Result<Self, ArchiveIntegrityPolicyError> {
        let policy = Self {
            allowed_algorithms,
            required_algorithms,
            require_digest: true,
            reject_digest_mismatch: true,
            reject_unknown_algorithms: true,
            maximum_archive_size_bytes,
        };

        policy.validate()?;
        Ok(policy)
    }

    /// Validates policy consistency before it is applied.
    pub fn validate(&self) -> Result<(), ArchiveIntegrityPolicyError> {
        if self.allowed_algorithms.is_empty() {
            return Err(ArchiveIntegrityPolicyError::NoAllowedAlgorithms);
        }

        if self.required_algorithms.is_empty() && self.require_digest {
            return Err(ArchiveIntegrityPolicyError::NoRequiredAlgorithms);
        }

        if !self
            .required_algorithms
            .is_subset(&self.allowed_algorithms)
        {
            return Err(ArchiveIntegrityPolicyError::RequiredAlgorithmNotAllowed);
        }

        if self.maximum_archive_size_bytes == 0 {
            return Err(ArchiveIntegrityPolicyError::ZeroMaximumArchiveSize);
        }

        Ok(())
    }

    /// Determines whether an algorithm is accepted by this policy.
    pub fn allows_algorithm(
        &self,
        algorithm: IntegrityDigestAlgorithm,
    ) -> bool {
        self.allowed_algorithms.contains(&algorithm)
    }

    /// Determines whether an algorithm is mandatory.
    pub fn requires_algorithm(
        &self,
        algorithm: IntegrityDigestAlgorithm,
    ) -> bool {
        self.required_algorithms.contains(&algorithm)
    }

    /// Checks the archive size against the configured limit.
    pub fn validate_archive_size(
        &self,
        archive_size_bytes: u64,
    ) -> Result<(), ArchiveIntegrityPolicyError> {
        self.validate()?;

        if archive_size_bytes > self.maximum_archive_size_bytes {
            return Err(ArchiveIntegrityPolicyError::ArchiveTooLarge {
                actual: archive_size_bytes,
                maximum: self.maximum_archive_size_bytes,
            });
        }

        Ok(())
    }
}

/// Errors produced while validating an archive integrity policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArchiveIntegrityPolicyError {
    #[error("no digest algorithms are allowed")]
    NoAllowedAlgorithms,

    #[error("a digest is required but no required algorithm is configured")]
    NoRequiredAlgorithms,

    #[error("a required digest algorithm is not in the allowed set")]
    RequiredAlgorithmNotAllowed,

    #[error("maximum archive size must be greater than zero")]
    ZeroMaximumArchiveSize,

    #[error("archive size {actual} exceeds configured maximum {maximum}")]
    ArchiveTooLarge {
        actual: u64,
        maximum: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algorithms(
        values: &[IntegrityDigestAlgorithm],
    ) -> BTreeSet<IntegrityDigestAlgorithm> {
        values.iter().copied().collect()
    }

    #[test]
    fn default_policy_is_valid() {
        assert!(ArchiveIntegrityPolicy::default().validate().is_ok());
    }

    #[test]
    fn required_algorithm_must_be_allowed() {
        let policy = ArchiveIntegrityPolicy {
            allowed_algorithms: algorithms(&[IntegrityDigestAlgorithm::Sha256]),
            required_algorithms: algorithms(&[IntegrityDigestAlgorithm::Blake3]),
            ..ArchiveIntegrityPolicy::default()
        };

        assert_eq!(
            policy.validate(),
            Err(ArchiveIntegrityPolicyError::RequiredAlgorithmNotAllowed)
        );
    }

    #[test]
    fn empty_allowed_algorithms_are_rejected() {
        let policy = ArchiveIntegrityPolicy {
            allowed_algorithms: BTreeSet::new(),
            ..ArchiveIntegrityPolicy::default()
        };

        assert_eq!(
            policy.validate(),
            Err(ArchiveIntegrityPolicyError::NoAllowedAlgorithms)
        );
    }

    #[test]
    fn archive_size_limit_is_enforced() {
        let policy = ArchiveIntegrityPolicy::default();

        assert!(policy.validate_archive_size(1024).is_ok());

        assert!(matches!(
            policy.validate_archive_size(policy.maximum_archive_size_bytes + 1),
            Err(ArchiveIntegrityPolicyError::ArchiveTooLarge { .. })
        ));
    }

    #[test]
    fn algorithm_identifiers_are_stable() {
        assert_eq!(
            IntegrityDigestAlgorithm::Sha256.identifier(),
            "sha256"
        );
        assert_eq!(
            IntegrityDigestAlgorithm::Blake3.identifier(),
            "blake3"
        );
    }

    #[test]
    fn digest_lengths_are_defined() {
        assert_eq!(IntegrityDigestAlgorithm::Sha256.digest_length(), 32);
        assert_eq!(IntegrityDigestAlgorithm::Blake3.digest_length(), 32);
    }
}
