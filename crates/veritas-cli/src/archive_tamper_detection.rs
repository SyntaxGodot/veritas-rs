//! Archive tamper detection through cryptographic digest comparison.
//!
//! Digest matching detects changes relative to an expected digest. It does
//! not establish the authenticity of that expected digest.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Supported algorithms for archive tamper detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperDigestAlgorithm {
    Sha256,
    Blake3,
}

impl TamperDigestAlgorithm {
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    pub const fn output_length(self) -> usize {
        32
    }

    fn calculate(self, archive: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(archive).to_vec(),
            Self::Blake3 => blake3::hash(archive).as_bytes().to_vec(),
        }
    }
}

/// Outcome of an archive tamper detection operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperDetectionStatus {
    NoTamperingDetected,
    TamperingDetected,
}

/// Detailed result for one digest comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperDigestResult {
    pub algorithm: TamperDigestAlgorithm,
    pub expected_digest_hex: String,
    pub computed_digest_hex: String,
    pub matches: bool,
}

/// Report produced by archive tamper detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveTamperReport {
    pub archive_size_bytes: u64,
    pub status: TamperDetectionStatus,
    pub results: Vec<TamperDigestResult>,
}

impl ArchiveTamperReport {
    /// Returns true if every supplied expected digest matched.
    pub fn is_clean(&self) -> bool {
        self.status == TamperDetectionStatus::NoTamperingDetected
            && !self.results.is_empty()
            && self.results.iter().all(|result| result.matches)
    }

    /// Returns the number of digest comparisons that failed.
    pub fn mismatch_count(&self) -> usize {
        self.results.iter().filter(|result| !result.matches).count()
    }
}

/// Performs archive tamper detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveTamperDetector {
    maximum_archive_size_bytes: u64,
}

impl Default for ArchiveTamperDetector {
    fn default() -> Self {
        Self {
            maximum_archive_size_bytes: 10 * 1024 * 1024 * 1024,
        }
    }
}

impl ArchiveTamperDetector {
    /// Creates a detector with an explicit archive size limit.
    pub fn new(maximum_archive_size_bytes: u64) -> Result<Self, TamperDetectionError> {
        if maximum_archive_size_bytes == 0 {
            return Err(TamperDetectionError::InvalidSizeLimit);
        }

        Ok(Self {
            maximum_archive_size_bytes,
        })
    }

    /// Computes the digest of archive bytes.
    pub fn calculate_digest(
        algorithm: TamperDigestAlgorithm,
        archive: &[u8],
    ) -> Vec<u8> {
        algorithm.calculate(archive)
    }

    /// Compares archive bytes with one expected digest.
    pub fn verify_digest(
        &self,
        algorithm: TamperDigestAlgorithm,
        archive: &[u8],
        expected_digest: &[u8],
    ) -> Result<TamperDigestResult, TamperDetectionError> {
        self.validate_archive_size(archive)?;

        if expected_digest.len() != algorithm.output_length() {
            return Err(TamperDetectionError::InvalidExpectedDigestLength {
                expected: algorithm.output_length(),
                actual: expected_digest.len(),
            });
        }

        let computed_digest = algorithm.calculate(archive);
        let matches = constant_time_equal(&computed_digest, expected_digest);

        Ok(TamperDigestResult {
            algorithm,
            expected_digest_hex: encode_hex(expected_digest),
            computed_digest_hex: encode_hex(&computed_digest),
            matches,
        })
    }

    /// Checks an archive against multiple expected digests.
    ///
    /// An empty expected-digest list is rejected: absence of evidence must
    /// never be interpreted as evidence that an archive is intact.
    pub fn detect(
        &self,
        archive: &[u8],
        expected_digests: &[(TamperDigestAlgorithm, Vec<u8>)],
    ) -> Result<ArchiveTamperReport, TamperDetectionError> {
        self.validate_archive_size(archive)?;

        if expected_digests.is_empty() {
            return Err(TamperDetectionError::NoExpectedDigests);
        }

        if expected_digests.len() > 16 {
            return Err(TamperDetectionError::TooManyExpectedDigests);
        }

        let mut seen_algorithms = std::collections::BTreeSet::new();
        let mut results = Vec::with_capacity(expected_digests.len());

        for (algorithm, expected_digest) in expected_digests {
            if !seen_algorithms.insert(*algorithm as u8) {
                return Err(TamperDetectionError::DuplicateAlgorithm(
                    algorithm.identifier().to_owned(),
                ));
            }

            results.push(self.verify_digest(
                *algorithm,
                archive,
                expected_digest,
            )?);
        }

        let status = if results.iter().all(|result| result.matches) {
            TamperDetectionStatus::NoTamperingDetected
        } else {
            TamperDetectionStatus::TamperingDetected
        };

        Ok(ArchiveTamperReport {
            archive_size_bytes: archive.len() as u64,
            status,
            results,
        })
    }

    fn validate_archive_size(
        &self,
        archive: &[u8],
    ) -> Result<(), TamperDetectionError> {
        let actual = archive.len() as u64;

        if actual > self.maximum_archive_size_bytes {
            return Err(TamperDetectionError::ArchiveTooLarge {
                actual,
                maximum: self.maximum_archive_size_bytes,
            });
        }

        Ok(())
    }
}

/// Errors returned by archive tamper detection.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TamperDetectionError {
    #[error("maximum archive size must be greater than zero")]
    InvalidSizeLimit,

    #[error("archive size {actual} exceeds maximum {maximum}")]
    ArchiveTooLarge {
        actual: u64,
        maximum: u64,
    },

    #[error("expected digest has length {actual}; expected {expected}")]
    InvalidExpectedDigestLength {
        expected: usize,
        actual: usize,
    },

    #[error("no expected digests were supplied")]
    NoExpectedDigests,

    #[error("too many expected digests")]
    TooManyExpectedDigests,

    #[error("duplicate digest algorithm: {0}")]
    DuplicateAlgorithm(String),
}

/// Compares equal-length byte strings without early exit on content.
fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut difference = 0u8;

    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }

    difference == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_sha256_digest_is_clean() {
        let detector = ArchiveTamperDetector::default();
        let archive = b"VERITAS-RS archive content";
        let digest = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Sha256,
            archive,
        );

        let report = detector
            .detect(
                archive,
                &[(TamperDigestAlgorithm::Sha256, digest)],
            )
            .unwrap();

        assert!(report.is_clean());
        assert_eq!(report.mismatch_count(), 0);
    }

    #[test]
    fn modified_archive_is_detected() {
        let detector = ArchiveTamperDetector::default();
        let original = b"original archive";
        let modified = b"modified archive";

        let expected = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Sha256,
            original,
        );

        let report = detector
            .detect(
                modified,
                &[(TamperDigestAlgorithm::Sha256, expected)],
            )
            .unwrap();

        assert_eq!(
            report.status,
            TamperDetectionStatus::TamperingDetected
        );
        assert_eq!(report.mismatch_count(), 1);
    }

    #[test]
    fn blake3_digest_is_supported() {
        let detector = ArchiveTamperDetector::default();
        let archive = b"blake3 verification";

        let digest = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Blake3,
            archive,
        );

        let result = detector
            .verify_digest(
                TamperDigestAlgorithm::Blake3,
                archive,
                &digest,
            )
            .unwrap();

        assert!(result.matches);
        assert_eq!(result.computed_digest_hex.len(), 64);
    }

    #[test]
    fn malformed_digest_length_is_rejected() {
        let detector = ArchiveTamperDetector::default();

        let result = detector.verify_digest(
            TamperDigestAlgorithm::Sha256,
            b"archive",
            &[0u8; 16],
        );

        assert!(matches!(
            result,
            Err(TamperDetectionError::InvalidExpectedDigestLength { .. })
        ));
    }

    #[test]
    fn empty_expected_digest_list_is_rejected() {
        let detector = ArchiveTamperDetector::default();

        assert_eq!(
            detector.detect(b"archive", &[]),
            Err(TamperDetectionError::NoExpectedDigests)
        );
    }

    #[test]
    fn duplicate_algorithms_are_rejected() {
        let detector = ArchiveTamperDetector::default();
        let archive = b"archive";
        let digest = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Sha256,
            archive,
        );

        let result = detector.detect(
            archive,
            &[
                (TamperDigestAlgorithm::Sha256, digest.clone()),
                (TamperDigestAlgorithm::Sha256, digest),
            ],
        );

        assert!(matches!(
            result,
            Err(TamperDetectionError::DuplicateAlgorithm(_))
        ));
    }

    #[test]
    fn archive_size_limit_is_enforced() {
        let detector = ArchiveTamperDetector::new(4).unwrap();
        let digest = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Sha256,
            b"large",
        );

        assert!(matches!(
            detector.detect(
                b"large",
                &[(TamperDigestAlgorithm::Sha256, digest)]
            ),
            Err(TamperDetectionError::ArchiveTooLarge { .. })
        ));
    }

    #[test]
    fn empty_archive_can_be_verified() {
        let detector = ArchiveTamperDetector::default();
        let archive = b"";
        let digest = ArchiveTamperDetector::calculate_digest(
            TamperDigestAlgorithm::Sha256,
            archive,
        );

        let report = detector
            .detect(
                archive,
                &[(TamperDigestAlgorithm::Sha256, digest)],
            )
            .unwrap();

        assert!(report.is_clean());
        assert_eq!(report.archive_size_bytes, 0);
    }
}
