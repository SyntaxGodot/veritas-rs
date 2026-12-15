//! Structured verification reports for VERITAS audit chains.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::archive_audit_chain::{
    ArchiveAuditChain,
    AuditChainError,
};

/// Current audit verification report schema.
pub const AUDIT_VERIFICATION_SCHEMA_VERSION: u32 = 1;

/// Overall verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditVerificationStatus {
    Valid,
    Invalid,
}

/// Details about a failed audit-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationFailure {
    pub code: String,
    pub message: String,
    pub sequence: Option<u64>,
}

/// Structured result of verifying an audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub schema_version: u32,
    pub status: AuditVerificationStatus,
    pub checked_entries: usize,
    pub head_hash: String,
    pub failure: Option<AuditVerificationFailure>,
}

impl AuditVerificationReport {
    /// Returns true if verification succeeded.
    pub fn is_valid(&self) -> bool {
        self.status == AuditVerificationStatus::Valid
    }

    /// Returns true if verification failed.
    pub fn is_invalid(&self) -> bool {
        !self.is_valid()
    }

    /// Returns the failure code, if present.
    pub fn failure_code(&self) -> Option<&str> {
        self.failure
            .as_ref()
            .map(|failure| failure.code.as_str())
    }

    /// Validates report-level invariants.
    pub fn validate(&self) -> Result<(), AuditVerificationReportError> {
        if self.schema_version != AUDIT_VERIFICATION_SCHEMA_VERSION {
            return Err(
                AuditVerificationReportError::UnsupportedSchemaVersion(
                    self.schema_version,
                ),
            );
        }

        match (&self.status, &self.failure) {
            (AuditVerificationStatus::Valid, None) => Ok(()),
            (AuditVerificationStatus::Invalid, Some(failure)) => {
                if failure.code.trim().is_empty() {
                    return Err(
                        AuditVerificationReportError::EmptyFailureCode,
                    );
                }

                if failure.message.trim().is_empty() {
                    return Err(
                        AuditVerificationReportError::EmptyFailureMessage,
                    );
                }

                Ok(())
            }
            (AuditVerificationStatus::Valid, Some(_)) => Err(
                AuditVerificationReportError::UnexpectedFailure,
            ),
            (AuditVerificationStatus::Invalid, None) => Err(
                AuditVerificationReportError::MissingFailure,
            ),
        }
    }
}

/// Verifies an audit chain and returns a structured report.
///
/// A failed verification is represented in the report rather than
/// returned as an error. The Result is reserved for report construction
/// failures in future extensions.
pub fn verify_audit_chain(
    chain: &ArchiveAuditChain,
) -> AuditVerificationReport {
    let checked_entries = chain.len();
    let head_hash = chain.head_hash().to_string();

    match chain.verify() {
        Ok(()) => AuditVerificationReport {
            schema_version: AUDIT_VERIFICATION_SCHEMA_VERSION,
            status: AuditVerificationStatus::Valid,
            checked_entries,
            head_hash,
            failure: None,
        },
        Err(error) => {
            let failure = map_chain_error(&error);

            AuditVerificationReport {
                schema_version: AUDIT_VERIFICATION_SCHEMA_VERSION,
                status: AuditVerificationStatus::Invalid,
                checked_entries,
                head_hash,
                failure: Some(failure),
            }
        }
    }
}

fn map_chain_error(error: &AuditChainError) -> AuditVerificationFailure {
    match error {
        AuditChainError::InvalidEvent(inner) => AuditVerificationFailure {
            code: "INVALID_EVENT".to_string(),
            message: inner.to_string(),
            sequence: None,
        },
        AuditChainError::CanonicalSerialization(inner) => {
            AuditVerificationFailure {
                code: "CANONICAL_SERIALIZATION_FAILED".to_string(),
                message: inner.to_string(),
                sequence: None,
            }
        }
        AuditChainError::InvalidSequence { expected, actual } => {
            AuditVerificationFailure {
                code: "INVALID_SEQUENCE".to_string(),
                message: format!(
                    "expected sequence {expected}, received {actual}"
                ),
                sequence: Some(*actual),
            }
        }
        AuditChainError::PreviousHashMismatch { sequence } => {
            AuditVerificationFailure {
                code: "PREVIOUS_HASH_MISMATCH".to_string(),
                message: format!(
                    "previous hash does not match at sequence {sequence}"
                ),
                sequence: Some(*sequence),
            }
        }
        AuditChainError::EntryHashMismatch { sequence } => {
            AuditVerificationFailure {
                code: "ENTRY_HASH_MISMATCH".to_string(),
                message: format!(
                    "entry hash does not match at sequence {sequence}"
                ),
                sequence: Some(*sequence),
            }
        }
        AuditChainError::DuplicateEventId(id) => AuditVerificationFailure {
            code: "DUPLICATE_EVENT_ID".to_string(),
            message: format!("duplicate event identifier: {id}"),
            sequence: None,
        },
        AuditChainError::EmptyPreviousHash => AuditVerificationFailure {
            code: "EMPTY_PREVIOUS_HASH".to_string(),
            message: "previous hash is empty".to_string(),
            sequence: None,
        },
    }
}

/// Report validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerificationReportError {
    UnsupportedSchemaVersion(u32),
    EmptyFailureCode,
    EmptyFailureMessage,
    UnexpectedFailure,
    MissingFailure,
}

impl fmt::Display for AuditVerificationReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(
                    formatter,
                    "unsupported verification report schema version: {version}"
                )
            }
            Self::EmptyFailureCode => {
                write!(formatter, "verification failure code is empty")
            }
            Self::EmptyFailureMessage => {
                write!(formatter, "verification failure message is empty")
            }
            Self::UnexpectedFailure => {
                write!(
                    formatter,
                    "valid verification report cannot contain a failure"
                )
            }
            Self::MissingFailure => {
                write!(
                    formatter,
                    "invalid verification report must contain a failure"
                )
            }
        }
    }
}

impl std::error::Error for AuditVerificationReportError {}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::archive_audit_chain::ArchiveAuditChain;
    use crate::archive_audit_event::{
        ArchiveAuditEvent,
        AuditAction,
        AuditActor,
    };

    fn event(sequence: u64, id: &str) -> ArchiveAuditEvent {
        ArchiveAuditEvent::new(
            id,
            sequence,
            1_800_000_000 + sequence,
            AuditActor {
                actor_id: "verification-test".to_string(),
                actor_type: "test".to_string(),
            },
            AuditAction::ArchiveCreated,
            "archive-001",
            "Created archive",
        )
    }

    fn valid_chain() -> ArchiveAuditChain {
        let mut chain = ArchiveAuditChain::new();

        chain.append(event(1, "event-1")).unwrap();
        chain.append(event(2, "event-2")).unwrap();

        chain
    }

    #[test]
    fn verifies_valid_chain() {
        let chain = valid_chain();

        let report = verify_audit_chain(&chain);

        assert!(report.is_valid());
        assert_eq!(report.checked_entries, 2);
        assert!(report.failure.is_none());
        assert!(report.validate().is_ok());
    }

    #[test]
    fn verifies_empty_chain() {
        let chain = ArchiveAuditChain::new();

        let report = verify_audit_chain(&chain);

        assert!(report.is_valid());
        assert_eq!(report.checked_entries, 0);
        assert!(report.validate().is_ok());
    }

    #[test]
    fn detects_modified_event() {
        let mut chain = valid_chain();

        chain.entries[0].event.description =
            "modified description".to_string();

        let report = verify_audit_chain(&chain);

        assert!(report.is_invalid());
        assert_eq!(
            report.failure_code(),
            Some("ENTRY_HASH_MISMATCH")
        );
        assert!(report.validate().is_ok());
    }

    #[test]
    fn detects_modified_previous_hash() {
        let mut chain = valid_chain();

        chain.entries[1].previous_hash = "00".repeat(32);

        let report = verify_audit_chain(&chain);

        assert!(report.is_invalid());
        assert_eq!(
            report.failure_code(),
            Some("PREVIOUS_HASH_MISMATCH")
        );
    }

    #[test]
    fn reports_invalid_sequence() {
        let mut chain = valid_chain();

        chain.entries[1].event.sequence = 9;

        let report = verify_audit_chain(&chain);

        assert!(report.is_invalid());
        assert_eq!(report.failure_code(), Some("INVALID_SEQUENCE"));
        assert_eq!(
            report.failure.as_ref().unwrap().sequence,
            Some(2)
        );
    }

    #[test]
    fn report_roundtrip_serialization() {
        let report = verify_audit_chain(&valid_chain());

        let json = serde_json::to_string(&report).unwrap();
        let restored: AuditVerificationReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn rejects_valid_report_with_failure() {
        let mut report = verify_audit_chain(&valid_chain());

        report.failure = Some(AuditVerificationFailure {
            code: "UNEXPECTED".to_string(),
            message: "unexpected failure".to_string(),
            sequence: None,
        });

        assert_eq!(
            report.validate(),
            Err(AuditVerificationReportError::UnexpectedFailure)
        );
    }

    #[test]
    fn rejects_invalid_report_without_failure() {
        let mut report = verify_audit_chain(&valid_chain());

        report.status = AuditVerificationStatus::Invalid;

        assert_eq!(
            report.validate(),
            Err(AuditVerificationReportError::MissingFailure)
        );
    }
}
