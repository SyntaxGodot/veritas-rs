//! Reusable cryptographic digest abstraction for VERITAS archives.
//!
//! Archive values are serialized using VERITAS canonical JSON before hashing.
//! This module currently supports SHA-256.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::archive_canonical::canonical_serialize;
use crate::archive_sha256::{encode_hex, sha256_bytes};

/// Supported digest algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    Sha256,
}

impl DigestAlgorithm {
    /// Returns the stable algorithm identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Digest metadata for canonical archive content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDigest {
    pub algorithm: DigestAlgorithm,
    pub canonical_format: String,
    pub digest_hex: String,
    pub content_size_bytes: u64,
}

impl ArchiveDigest {
    /// Calculates a digest from a serializable archive value.
    pub fn calculate<T: Serialize>(
        value: &T,
        algorithm: DigestAlgorithm,
    ) -> Result<Self, ArchiveDigestError> {
        let canonical = canonical_serialize(value)
            .map_err(|error| ArchiveDigestError::Canonicalization(error.to_string()))?;

        let digest = match algorithm {
            DigestAlgorithm::Sha256 => sha256_bytes(&canonical),
        };

        Ok(Self {
            algorithm,
            canonical_format: crate::archive_canonical::CANONICAL_FORMAT_VERSION.to_string(),
            digest_hex: encode_hex(&digest),
            content_size_bytes: canonical.len() as u64,
        })
    }

    /// Recalculates and compares the digest against this record.
    pub fn verify<T: Serialize>(
        &self,
        value: &T,
    ) -> Result<bool, ArchiveDigestError> {
        let calculated = Self::calculate(value, self.algorithm)?;

        if calculated.canonical_format != self.canonical_format {
            return Err(ArchiveDigestError::CanonicalFormatMismatch {
                expected: self.canonical_format.clone(),
                actual: calculated.canonical_format,
            });
        }

        Ok(calculated.digest_hex == self.digest_hex
            && calculated.content_size_bytes == self.content_size_bytes)
    }

    /// Returns the digest as a lowercase hexadecimal string.
    pub fn hex(&self) -> &str {
        &self.digest_hex
    }
}

/// Errors produced by digest calculation or verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveDigestError {
    Canonicalization(String),
    CanonicalFormatMismatch {
        expected: String,
        actual: String,
    },
}

impl fmt::Display for ArchiveDigestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canonicalization(message) => {
                write!(formatter, "canonicalization failed: {message}")
            }
            Self::CanonicalFormatMismatch { expected, actual } => {
                write!(
                    formatter,
                    "canonical format mismatch: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl std::error::Error for ArchiveDigestError {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn calculates_sha256_digest() {
        let value = json!({
            "project": "VERITAS-RS",
            "version": 1
        });

        let digest = ArchiveDigest::calculate(
            &value,
            DigestAlgorithm::Sha256,
        )
        .expect("digest calculation should succeed");

        assert_eq!(digest.algorithm, DigestAlgorithm::Sha256);
        assert_eq!(digest.canonical_format, "veritas-json-v1");
        assert_eq!(digest.digest_hex.len(), 64);
        assert!(digest.content_size_bytes > 0);
    }

    #[test]
    fn verifies_unchanged_content() {
        let value = json!({
            "name": "archive",
            "version": 1
        });

        let digest = ArchiveDigest::calculate(
            &value,
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        assert!(digest.verify(&value).unwrap());
    }

    #[test]
    fn detects_modified_content() {
        let original = json!({
            "name": "archive",
            "version": 1
        });

        let modified = json!({
            "name": "archive",
            "version": 2
        });

        let digest = ArchiveDigest::calculate(
            &original,
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        assert!(!digest.verify(&modified).unwrap());
    }

    #[test]
    fn canonical_key_order_does_not_change_digest() {
        let first = json!({
            "alpha": 1,
            "beta": 2
        });

        let second = json!({
            "beta": 2,
            "alpha": 1
        });

        let first_digest = ArchiveDigest::calculate(
            &first,
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        let second_digest = ArchiveDigest::calculate(
            &second,
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        assert_eq!(first_digest.digest_hex, second_digest.digest_hex);
    }

    #[test]
    fn digest_record_roundtrips_through_json() {
        let value = json!({"artifact": "research-result"});

        let digest = ArchiveDigest::calculate(
            &value,
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        let serialized = serde_json::to_string(&digest).unwrap();
        let restored: ArchiveDigest =
            serde_json::from_str(&serialized).unwrap();

        assert_eq!(digest, restored);
    }

    #[test]
    fn exposes_stable_algorithm_identifier() {
        assert_eq!(DigestAlgorithm::Sha256.as_str(), "sha256");
    }
}
