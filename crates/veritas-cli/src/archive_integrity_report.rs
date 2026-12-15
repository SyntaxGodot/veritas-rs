//! Structured reporting for archive integrity verification.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Integrity digest algorithm recorded in a verification report.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityReportAlgorithm {
    Sha256,
    Blake3,
}

impl IntegrityReportAlgorithm {
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Result of verifying one archive digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DigestVerificationResult {
    Verified {
        expected_hex: String,
        computed_hex: String,
    },
    Mismatch {
        expected_hex: String,
        computed_hex: String,
    },
    Missing,
    Unsupported {
        algorithm_identifier: String,
    },
}

/// Severity assigned to an integrity finding.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityFindingSeverity {
    Info,
    Warning,
    Error,
    Critical,
}

/// Machine-readable integrity finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityFinding {
    pub code: String,
    pub severity: IntegrityFindingSeverity,
    pub message: String,
}

/// Overall archive integrity status.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveIntegrityStatus {
    Verified,
    Failed,
    Incomplete,
}

/// Report generated after archive integrity verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveIntegrityReport {
    pub schema_version: u32,
    pub archive_id: String,
    pub archive_size_bytes: u64,
    pub status: ArchiveIntegrityStatus,
    pub digest_results: BTreeMap<IntegrityReportAlgorithm, DigestVerificationResult>,
    pub findings: Vec<IntegrityFinding>,
}

impl ArchiveIntegrityReport {
    pub const SCHEMA_VERSION: u32 = 1;
    pub const MAX_ARCHIVE_ID_LENGTH: usize = 128;
    pub const MAX_FINDINGS: usize = 10_000;
    pub const MAX_DIGEST_RESULTS: usize = 16;
    pub const MAX_MESSAGE_LENGTH: usize = 4_096;

    /// Creates a report and derives its overall status from its results.
    pub fn new(
        archive_id: String,
        archive_size_bytes: u64,
        digest_results: BTreeMap<IntegrityReportAlgorithm, DigestVerificationResult>,
        findings: Vec<IntegrityFinding>,
    ) -> Result<Self, ArchiveIntegrityReportError> {
        let status = Self::derive_status(&digest_results, &findings);

        let report = Self {
            schema_version: Self::SCHEMA_VERSION,
            archive_id,
            archive_size_bytes,
            status,
            digest_results,
            findings,
        };

        report.validate()?;
        Ok(report)
    }

    /// Validates report structure and consistency.
    pub fn validate(&self) -> Result<(), ArchiveIntegrityReportError> {
        if self.schema_version != Self::SCHEMA_VERSION {
            return Err(ArchiveIntegrityReportError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.archive_id.is_empty()
            || self.archive_id.len() > Self::MAX_ARCHIVE_ID_LENGTH
            || self.archive_id.trim() != self.archive_id
            || self.archive_id.chars().any(char::is_control)
        {
            return Err(ArchiveIntegrityReportError::InvalidArchiveId);
        }

        if self.digest_results.len() > Self::MAX_DIGEST_RESULTS {
            return Err(ArchiveIntegrityReportError::TooManyDigestResults);
        }

        if self.findings.len() > Self::MAX_FINDINGS {
            return Err(ArchiveIntegrityReportError::TooManyFindings);
        }

        for finding in &self.findings {
            if finding.code.is_empty()
                || finding.code.len() > 128
                || finding.code.chars().any(char::is_control)
            {
                return Err(ArchiveIntegrityReportError::InvalidFindingCode);
            }

            if finding.message.len() > Self::MAX_MESSAGE_LENGTH
                || finding.message.chars().any(|c| c == '\0')
            {
                return Err(ArchiveIntegrityReportError::InvalidFindingMessage);
            }
        }

        for result in self.digest_results.values() {
            match result {
                DigestVerificationResult::Verified {
                    expected_hex,
                    computed_hex,
                }
                | DigestVerificationResult::Mismatch {
                    expected_hex,
                    computed_hex,
                } => {
                    if !valid_hex_digest(expected_hex)
                        || !valid_hex_digest(computed_hex)
                    {
                        return Err(ArchiveIntegrityReportError::InvalidDigestEncoding);
                    }
                }
                DigestVerificationResult::Missing => {}
                DigestVerificationResult::Unsupported {
                    algorithm_identifier,
                } => {
                    if algorithm_identifier.is_empty()
                        || algorithm_identifier.len() > 64
                        || algorithm_identifier
                            .chars()
                            .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                    {
                        return Err(
                            ArchiveIntegrityReportError::InvalidAlgorithmIdentifier,
                        );
                    }
                }
            }
        }

        let expected_status = Self::derive_status(&self.digest_results, &self.findings);
        if self.status != expected_status {
            return Err(ArchiveIntegrityReportError::InconsistentStatus);
        }

        Ok(())
    }

    /// Returns true only when the report indicates complete successful checks.
    pub fn is_verified(&self) -> bool {
        self.status == ArchiveIntegrityStatus::Verified
    }

    /// Returns the number of digest checks that matched.
    pub fn verified_digest_count(&self) -> usize {
        self.digest_results
            .values()
            .filter(|result| matches!(result, DigestVerificationResult::Verified { .. }))
            .count()
    }

    /// Returns the number of digest mismatches.
    pub fn mismatch_count(&self) -> usize {
        self.digest_results
            .values()
            .filter(|result| matches!(result, DigestVerificationResult::Mismatch { .. }))
            .count()
    }

    fn derive_status(
        results: &BTreeMap<IntegrityReportAlgorithm, DigestVerificationResult>,
        findings: &[IntegrityFinding],
    ) -> ArchiveIntegrityStatus {
        let has_mismatch = results
            .values()
            .any(|result| matches!(result, DigestVerificationResult::Mismatch { .. }));

        let has_critical_finding = findings.iter().any(|finding| {
            finding.severity == IntegrityFindingSeverity::Critical
        });

        if has_mismatch || has_critical_finding {
            return ArchiveIntegrityStatus::Failed;
        }

        let has_verified = results
            .values()
            .any(|result| matches!(result, DigestVerificationResult::Verified { .. }));

        let has_incomplete_result = results.values().any(|result| {
            matches!(
                result,
                DigestVerificationResult::Missing
                    | DigestVerificationResult::Unsupported { .. }
            )
        });

        let has_error = findings.iter().any(|finding| {
            finding.severity == IntegrityFindingSeverity::Error
        });

        if has_verified && !has_incomplete_result && !has_error {
            ArchiveIntegrityStatus::Verified
        } else {
            ArchiveIntegrityStatus::Incomplete
        }
    }
}

fn valid_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Errors returned when constructing or validating an integrity report.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ArchiveIntegrityReportError {
    #[error("unsupported integrity report schema version: {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("invalid archive identifier")]
    InvalidArchiveId,

    #[error("too many digest results")]
    TooManyDigestResults,

    #[error("too many integrity findings")]
    TooManyFindings,

    #[error("invalid finding code")]
    InvalidFindingCode,

    #[error("invalid finding message")]
    InvalidFindingMessage,

    #[error("invalid digest encoding")]
    InvalidDigestEncoding,

    #[error("invalid digest algorithm identifier")]
    InvalidAlgorithmIdentifier,

    #[error("report status does not match its results")]
    InconsistentStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> ArchiveIntegrityReport {
        let digest = "a".repeat(64);
        let mut results = BTreeMap::new();

        results.insert(
            IntegrityReportAlgorithm::Sha256,
            DigestVerificationResult::Verified {
                expected_hex: digest.clone(),
                computed_hex: digest,
            },
        );

        ArchiveIntegrityReport::new(
            "archive-001".to_owned(),
            4096,
            results,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn valid_report_is_verified() {
        let report = sample_report();

        assert!(report.validate().is_ok());
        assert!(report.is_verified());
        assert_eq!(report.verified_digest_count(), 1);
        assert_eq!(report.mismatch_count(), 0);
    }

    #[test]
    fn mismatch_produces_failed_status() {
        let mut results = BTreeMap::new();

        results.insert(
            IntegrityReportAlgorithm::Sha256,
            DigestVerificationResult::Mismatch {
                expected_hex: "a".repeat(64),
                computed_hex: "b".repeat(64),
            },
        );

        let report = ArchiveIntegrityReport::new(
            "archive-002".to_owned(),
            100,
            results,
            Vec::new(),
        )
        .unwrap();

        assert_eq!(report.status, ArchiveIntegrityStatus::Failed);
        assert_eq!(report.mismatch_count(), 1);
    }

    #[test]
    fn missing_digest_produces_incomplete_status() {
        let mut results = BTreeMap::new();
        results.insert(
            IntegrityReportAlgorithm::Sha256,
            DigestVerificationResult::Missing,
        );

        let report = ArchiveIntegrityReport::new(
            "archive-003".to_owned(),
            100,
            results,
            Vec::new(),
        )
        .unwrap();

        assert_eq!(report.status, ArchiveIntegrityStatus::Incomplete);
    }

    #[test]
    fn critical_finding_fails_report() {
        let mut results = BTreeMap::new();
        results.insert(
            IntegrityReportAlgorithm::Sha256,
            DigestVerificationResult::Verified {
                expected_hex: "c".repeat(64),
                computed_hex: "c".repeat(64),
            },
        );

        let report = ArchiveIntegrityReport::new(
            "archive-004".to_owned(),
            100,
            results,
            vec![IntegrityFinding {
                code: "critical_manifest_violation".to_owned(),
                severity: IntegrityFindingSeverity::Critical,
                message: "Critical integrity violation".to_owned(),
            }],
        )
        .unwrap();

        assert_eq!(report.status, ArchiveIntegrityStatus::Failed);
    }

    #[test]
    fn inconsistent_status_is_rejected() {
        let mut report = sample_report();
        report.status = ArchiveIntegrityStatus::Failed;

        assert_eq!(
            report.validate(),
            Err(ArchiveIntegrityReportError::InconsistentStatus)
        );
    }

    #[test]
    fn invalid_digest_encoding_is_rejected() {
        let mut report = sample_report();

        report.digest_results.insert(
            IntegrityReportAlgorithm::Blake3,
            DigestVerificationResult::Verified {
                expected_hex: "not-a-digest".to_owned(),
                computed_hex: "b".repeat(64),
            },
        );

        assert_eq!(
            report.validate(),
            Err(ArchiveIntegrityReportError::InvalidDigestEncoding)
        );
    }

    #[test]
    fn report_serializes_and_deserializes() {
        let report = sample_report();
        let json = serde_json::to_string(&report).unwrap();
        let restored: ArchiveIntegrityReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
        assert!(restored.validate().is_ok());
    }
}
