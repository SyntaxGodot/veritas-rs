use crate::execution_attestation::{
    ExecutionAttestation,
    ExecutionOutcome,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_REQUIRED_METADATA_KEYS: usize = 128;
const MAX_CLOCK_SKEW_SECONDS: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationValidationPolicy {
    pub require_successful_execution: bool,
    pub require_artifact_digest: bool,
    pub require_nonzero_duration: bool,
    pub require_metadata_keys: BTreeSet<String>,
    pub maximum_duration_seconds: Option<u64>,
    pub maximum_future_skew_seconds: u64,
}

impl Default for AttestationValidationPolicy {
    fn default() -> Self {
        Self {
            require_successful_execution: true,
            require_artifact_digest: false,
            require_nonzero_duration: false,
            require_metadata_keys: BTreeSet::new(),
            maximum_duration_seconds: None,
            maximum_future_skew_seconds: 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationFindingSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationFindingCode {
    InvalidCommitment,
    InvalidSchema,
    UnsuccessfulExecution,
    MissingArtifactDigest,
    ZeroDuration,
    DurationExceeded,
    FutureTimestamp,
    MissingMetadata,
    InvalidPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationFinding {
    pub code: AttestationFindingCode,
    pub severity: AttestationFindingSeverity,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationValidationStatus {
    Valid,
    ValidWithWarnings,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationValidationReport {
    pub attestation_id: String,
    pub status: AttestationValidationStatus,
    pub findings: Vec<AttestationFinding>,
    pub checked_at: u64,
    pub policy_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestationPolicyError {
    #[error("too many required metadata keys")]
    TooManyMetadataKeys,

    #[error("required metadata key is empty or too long")]
    InvalidMetadataKey,

    #[error("future clock skew exceeds the permitted maximum")]
    ExcessiveClockSkew,
}

pub struct AttestationValidator;

impl AttestationValidationPolicy {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn validate(&self) -> Result<(), AttestationPolicyError> {
        if self.require_metadata_keys.len()
            > MAX_REQUIRED_METADATA_KEYS
        {
            return Err(
                AttestationPolicyError::TooManyMetadataKeys,
            );
        }

        if self.require_metadata_keys.iter().any(|key| {
            key.trim().is_empty()
                || key.len() > 512
                || key.trim() != key
        }) {
            return Err(
                AttestationPolicyError::InvalidMetadataKey,
            );
        }

        if self.maximum_future_skew_seconds
            > MAX_CLOCK_SKEW_SECONDS
        {
            return Err(
                AttestationPolicyError::ExcessiveClockSkew,
            );
        }

        Ok(())
    }
}

impl AttestationValidator {
    pub fn validate(
        attestation: &ExecutionAttestation,
        policy: &AttestationValidationPolicy,
        checked_at: u64,
    ) -> AttestationValidationReport {
        let mut findings = Vec::new();

        if policy.validate().is_err() {
            findings.push(Self::finding(
                AttestationFindingCode::InvalidPolicy,
                AttestationFindingSeverity::Error,
                "The supplied validation policy is invalid.",
            ));

            return Self::report(
                attestation,
                findings,
                checked_at,
            );
        }

        if let Err(error) = attestation.validate() {
            let (code, message) = match error {
                crate::execution_attestation::AttestationError::UnsupportedVersion => (
                    AttestationFindingCode::InvalidSchema,
                    "Unsupported execution attestation schema version.",
                ),
                _ => (
                    AttestationFindingCode::InvalidCommitment,
                    "Execution attestation integrity validation failed.",
                ),
            };

            findings.push(Self::finding(
                code,
                AttestationFindingSeverity::Error,
                message,
            ));
        }

        let duration = attestation.duration_seconds();

        if policy.require_nonzero_duration && duration == 0 {
            findings.push(Self::finding(
                AttestationFindingCode::ZeroDuration,
                AttestationFindingSeverity::Error,
                "Policy requires a nonzero execution duration.",
            ));
        }

        if let Some(maximum) = policy.maximum_duration_seconds {
            if duration > maximum {
                findings.push(Self::finding(
                    AttestationFindingCode::DurationExceeded,
                    AttestationFindingSeverity::Error,
                    "Execution duration exceeds the configured maximum.",
                ));
            }
        }

        if attestation.started_at > checked_at.saturating_add(
            policy.maximum_future_skew_seconds,
        ) {
            findings.push(Self::finding(
                AttestationFindingCode::FutureTimestamp,
                AttestationFindingSeverity::Error,
                "Execution start timestamp is too far in the future.",
            ));
        }

        if attestation.completed_at > checked_at.saturating_add(
            policy.maximum_future_skew_seconds,
        ) {
            findings.push(Self::finding(
                AttestationFindingCode::FutureTimestamp,
                AttestationFindingSeverity::Error,
                "Execution completion timestamp is too far in the future.",
            ));
        }

        if policy.require_successful_execution
            && attestation.outcome != ExecutionOutcome::Succeeded
        {
            findings.push(Self::finding(
                AttestationFindingCode::UnsuccessfulExecution,
                AttestationFindingSeverity::Error,
                "Policy requires a successful execution.",
            ));
        }

        if policy.require_artifact_digest
            && attestation.artifact_digest.is_none()
        {
            findings.push(Self::finding(
                AttestationFindingCode::MissingArtifactDigest,
                AttestationFindingSeverity::Error,
                "Required artifact digest is missing.",
            ));
        }

        for key in &policy.require_metadata_keys {
            if !attestation.metadata.contains_key(key) {
                findings.push(Self::finding(
                    AttestationFindingCode::MissingMetadata,
                    AttestationFindingSeverity::Error,
                    "A required metadata key is missing.",
                ));
            }
        }

        Self::report(attestation, findings, checked_at)
    }

    fn finding(
        code: AttestationFindingCode,
        severity: AttestationFindingSeverity,
        message: &str,
    ) -> AttestationFinding {
        AttestationFinding {
            code,
            severity,
            message: message.to_string(),
        }
    }

    fn report(
        attestation: &ExecutionAttestation,
        findings: Vec<AttestationFinding>,
        checked_at: u64,
    ) -> AttestationValidationReport {
        let has_errors = findings.iter().any(|finding| {
            finding.severity == AttestationFindingSeverity::Error
        });

        let has_warnings = findings.iter().any(|finding| {
            finding.severity == AttestationFindingSeverity::Warning
        });

        let status = if has_errors {
            AttestationValidationStatus::Rejected
        } else if has_warnings {
            AttestationValidationStatus::ValidWithWarnings
        } else {
            AttestationValidationStatus::Valid
        };

        AttestationValidationReport {
            attestation_id: attestation.attestation_id.clone(),
            status,
            findings,
            checked_at,
            policy_version: AttestationValidationPolicy::CURRENT_VERSION,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_attestation::ExecutionAttestation;
    use std::collections::BTreeMap;

    fn sample() -> ExecutionAttestation {
        ExecutionAttestation::create(
            "attestation-001".to_string(),
            "experiment-001".to_string(),
            "execution-001".to_string(),
            100,
            110,
            ExecutionOutcome::Succeeded,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            Some([4u8; 32]),
            Some(0),
            BTreeMap::from([
                ("runner".to_string(), "ci".to_string()),
            ]),
        )
        .expect("valid attestation")
    }

    #[test]
    fn accepts_valid_attestation() {
        let report = AttestationValidator::validate(
            &sample(),
            &AttestationValidationPolicy::default(),
            120,
        );

        assert_eq!(
            report.status,
            AttestationValidationStatus::Valid
        );
    }

    #[test]
    fn rejects_unsuccessful_execution() {
        let mut attestation = sample();
        attestation.outcome = ExecutionOutcome::Failed;
        attestation.exit_code = Some(1);

        // Recompute the commitment through the public constructor.
        let attestation = ExecutionAttestation::create(
            attestation.attestation_id,
            attestation.experiment_id,
            attestation.execution_id,
            attestation.started_at,
            attestation.completed_at,
            attestation.outcome,
            attestation.environment_digest,
            attestation.dependency_lock_digest,
            attestation.reproducibility_fingerprint,
            attestation.artifact_digest,
            attestation.exit_code,
            attestation.metadata,
        )
        .expect("valid failed execution attestation");

        let report = AttestationValidator::validate(
            &attestation,
            &AttestationValidationPolicy::default(),
            120,
        );

        assert_eq!(
            report.status,
            AttestationValidationStatus::Rejected
        );
    }

    #[test]
    fn rejects_missing_artifact_digest() {
        let attestation = ExecutionAttestation::create(
            "attestation".to_string(),
            "experiment".to_string(),
            "execution".to_string(),
            100,
            110,
            ExecutionOutcome::Succeeded,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            None,
            Some(0),
            BTreeMap::new(),
        )
        .expect("valid attestation");

        let policy = AttestationValidationPolicy {
            require_artifact_digest: true,
            ..Default::default()
        };

        let report =
            AttestationValidator::validate(&attestation, &policy, 120);

        assert_eq!(
            report.status,
            AttestationValidationStatus::Rejected
        );
    }

    #[test]
    fn rejects_future_timestamp() {
        let report = AttestationValidator::validate(
            &sample(),
            &AttestationValidationPolicy::default(),
            100,
        );

        assert_eq!(
            report.status,
            AttestationValidationStatus::Rejected
        );
    }

    #[test]
    fn rejects_missing_required_metadata() {
        let policy = AttestationValidationPolicy {
            require_metadata_keys: BTreeSet::from([
                "git_revision".to_string(),
            ]),
            ..Default::default()
        };

        let report =
            AttestationValidator::validate(&sample(), &policy, 120);

        assert_eq!(
            report.status,
            AttestationValidationStatus::Rejected
        );

        assert!(report.findings.iter().any(|finding| {
            finding.code == AttestationFindingCode::MissingMetadata
        }));
    }

    #[test]
    fn rejects_invalid_policy() {
        let policy = AttestationValidationPolicy {
            maximum_future_skew_seconds: MAX_CLOCK_SKEW_SECONDS + 1,
            ..Default::default()
        };

        let report =
            AttestationValidator::validate(&sample(), &policy, 120);

        assert_eq!(
            report.status,
            AttestationValidationStatus::Rejected
        );
    }

    #[test]
    fn rejects_excessive_execution_duration() {
        let policy = AttestationValidationPolicy {
            maximum_duration_seconds: Some(5),
            ..Default::default()
        };

        let report =
            AttestationValidator::validate(&sample(), &policy, 120);

        assert!(report.findings.iter().any(|finding| {
            finding.code == AttestationFindingCode::DurationExceeded
        }));
    }
}
