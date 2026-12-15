//! Structured reports for VERITAS archive signature verification.

use serde::{Deserialize, Serialize};
use std::fmt;

use crate::archive_verification::ArchiveVerificationResult;

/// Overall outcome of a signature verification operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureReportStatus {
    Verified,
    Failed,
    NotVerified,
}

/// Machine-readable signature verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSignatureReport {
    pub schema_version: u32,
    pub status: SignatureReportStatus,
    pub archive_id: String,
    pub key_id: Option<String>,
    pub algorithm: Option<String>,
    pub checked_at_unix: u64,
    pub message: String,
    pub failure_code: Option<String>,
    pub digest_hex: Option<String>,
}

impl ArchiveSignatureReport {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// Creates a report from a successful cryptographic verification.
    pub fn verified(
        archive_id: impl Into<String>,
        digest_hex: impl Into<String>,
        checked_at_unix: u64,
        result: &ArchiveVerificationResult,
    ) -> Result<Self, SignatureReportError> {
        if !result.valid {
            return Err(SignatureReportError::InconsistentResult);
        }

        let report = Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            status: SignatureReportStatus::Verified,
            archive_id: archive_id.into(),
            key_id: Some(result.key_id.clone()),
            algorithm: Some(result.algorithm.clone()),
            checked_at_unix,
            message: result.message.clone(),
            failure_code: None,
            digest_hex: Some(digest_hex.into()),
        };

        report.validate()?;
        Ok(report)
    }

    /// Creates a report for a failed verification attempt.
    pub fn failed(
        archive_id: impl Into<String>,
        checked_at_unix: u64,
        failure_code: impl Into<String>,
        message: impl Into<String>,
        key_id: Option<String>,
    ) -> Result<Self, SignatureReportError> {
        let report = Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            status: SignatureReportStatus::Failed,
            archive_id: archive_id.into(),
            key_id,
            algorithm: None,
            checked_at_unix,
            message: message.into(),
            failure_code: Some(failure_code.into()),
            digest_hex: None,
        };

        report.validate()?;
        Ok(report)
    }

    /// Creates a report when no cryptographic verification was performed.
    pub fn not_verified(
        archive_id: impl Into<String>,
        checked_at_unix: u64,
        message: impl Into<String>,
    ) -> Result<Self, SignatureReportError> {
        let report = Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            status: SignatureReportStatus::NotVerified,
            archive_id: archive_id.into(),
            key_id: None,
            algorithm: None,
            checked_at_unix,
            message: message.into(),
            failure_code: None,
            digest_hex: None,
        };

        report.validate()?;
        Ok(report)
    }

    /// Checks report consistency before serialization or publication.
    pub fn validate(&self) -> Result<(), SignatureReportError> {
        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(SignatureReportError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.archive_id.trim().is_empty() {
            return Err(SignatureReportError::EmptyArchiveId);
        }

        if self.message.trim().is_empty() {
            return Err(SignatureReportError::EmptyMessage);
        }

        match self.status {
            SignatureReportStatus::Verified => {
                if self.key_id.is_none()
                    || self.algorithm.is_none()
                    || self.digest_hex.is_none()
                    || self.failure_code.is_some()
                {
                    return Err(SignatureReportError::InconsistentResult);
                }
            }
            SignatureReportStatus::Failed => {
                if self.failure_code.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(SignatureReportError::MissingFailureCode);
                }
            }
            SignatureReportStatus::NotVerified => {
                if self.key_id.is_some()
                    || self.algorithm.is_some()
                    || self.failure_code.is_some()
                {
                    return Err(SignatureReportError::InconsistentResult);
                }
            }
        }

        Ok(())
    }

    pub fn is_verified(&self) -> bool {
        self.status == SignatureReportStatus::Verified
    }

    pub fn is_failure(&self) -> bool {
        self.status == SignatureReportStatus::Failed
    }
}

/// Signature report validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureReportError {
    UnsupportedSchemaVersion(u32),
    EmptyArchiveId,
    EmptyMessage,
    MissingFailureCode,
    InconsistentResult,
}

impl fmt::Display for SignatureReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported signature report version: {version}")
            }
            Self::EmptyArchiveId => formatter.write_str("archive identifier is empty"),
            Self::EmptyMessage => formatter.write_str("report message is empty"),
            Self::MissingFailureCode => {
                formatter.write_str("failed report requires a failure code")
            }
            Self::InconsistentResult => {
                formatter.write_str("signature report fields are inconsistent")
            }
        }
    }
}

impl std::error::Error for SignatureReportError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn verification_result() -> ArchiveVerificationResult {
        ArchiveVerificationResult {
            valid: true,
            key_id: "research-key-001".to_string(),
            algorithm: "ed25519".to_string(),
            message: "Signature verified".to_string(),
        }
    }

    #[test]
    fn creates_verified_report() {
        let report = ArchiveSignatureReport::verified(
            "archive-001",
            "a".repeat(64),
            100,
            &verification_result(),
        )
        .unwrap();

        assert!(report.is_verified());
        assert_eq!(report.status, SignatureReportStatus::Verified);
        assert_eq!(report.key_id.as_deref(), Some("research-key-001"));
    }

    #[test]
    fn creates_failed_report() {
        let report = ArchiveSignatureReport::failed(
            "archive-001",
            100,
            "SIGNATURE_INVALID",
            "Cryptographic verification failed",
            Some("research-key-001".to_string()),
        )
        .unwrap();

        assert!(report.is_failure());
        assert_eq!(
            report.failure_code.as_deref(),
            Some("SIGNATURE_INVALID")
        );
    }

    #[test]
    fn creates_not_verified_report() {
        let report = ArchiveSignatureReport::not_verified(
            "archive-001",
            100,
            "No signature was supplied",
        )
        .unwrap();

        assert_eq!(report.status, SignatureReportStatus::NotVerified);
        assert!(!report.is_verified());
    }

    #[test]
    fn rejects_empty_archive_identifier() {
        let result = ArchiveSignatureReport::not_verified(
            "",
            100,
            "No verification performed",
        );

        assert_eq!(
            result.unwrap_err(),
            SignatureReportError::EmptyArchiveId
        );
    }

    #[test]
    fn rejects_failed_report_without_failure_code() {
        let result = ArchiveSignatureReport::failed(
            "archive-001",
            100,
            "",
            "Verification failed",
            None,
        );

        assert_eq!(
            result.unwrap_err(),
            SignatureReportError::MissingFailureCode
        );
    }

    #[test]
    fn reports_roundtrip_through_json() {
        let report = ArchiveSignatureReport::verified(
            "archive-001",
            "a".repeat(64),
            100,
            &verification_result(),
        )
        .unwrap();

        let json = serde_json::to_string_pretty(&report).unwrap();
        let restored: ArchiveSignatureReport =
            serde_json::from_str(&json).unwrap();

        restored.validate().unwrap();
        assert_eq!(report, restored);
    }
}
