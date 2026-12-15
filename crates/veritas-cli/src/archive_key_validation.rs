use crate::archive_key_metadata::{
    ArchiveKeyMetadata,
    ArchiveKeyMetadataError,
    ArchiveKeyStatus,
};
use crate::archive_trust_policy::{
    ArchiveTrustPolicy,
    SignatureIdentity,
    TrustDecision,
    TrustRejectionReason,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Structured result of archive signing-key validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveKeyValidationReport {
    /// Identifier of the key that was evaluated.
    pub key_id: String,

    /// Whether the metadata passed validation.
    pub metadata_valid: bool,

    /// Whether the key is active at the evaluation timestamp.
    pub lifecycle_valid: bool,

    /// Whether the key satisfies the trust policy.
    pub trusted: bool,

    /// Timestamp used for validity evaluation.
    pub evaluated_at_unix: i64,

    /// Individual validation findings.
    pub findings: Vec<ArchiveKeyValidationFinding>,
}

impl ArchiveKeyValidationReport {
    /// Returns true only when all required checks passed.
    pub fn is_valid(&self) -> bool {
        self.metadata_valid
            && self.lifecycle_valid
            && self.trusted
            && self.findings.is_empty()
    }
}

/// Individual finding produced by key validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveKeyValidationFinding {
    /// Key metadata is structurally invalid.
    InvalidMetadata,

    /// Key is not active.
    InactiveKey,

    /// Key is outside its validity period.
    OutsideValidityPeriod,

    /// Key is not included in the trust allowlist.
    UntrustedKey,

    /// Key algorithm is not permitted.
    UnsupportedAlgorithm,

    /// Key strength is below the configured minimum.
    InsufficientKeyStrength,

    /// Key has been revoked.
    RevokedKey,

    /// Evaluation timestamp is invalid.
    InvalidEvaluationTimestamp,

    /// Trust policy configuration is invalid.
    InvalidTrustPolicy,

    /// Trust policy rejected the supplied identity.
    TrustPolicyRejected,
}

/// Errors returned by the validation API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveKeyValidationError {
    /// Metadata validation failed.
    InvalidMetadata(ArchiveKeyMetadataError),

    /// The evaluation timestamp is negative.
    InvalidTimestamp,

    /// The trust policy is malformed.
    InvalidPolicy(String),
}

impl fmt::Display for ArchiveKeyValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata(error) => {
                write!(formatter, "Invalid key metadata: {error:?}")
            }
            Self::InvalidTimestamp => {
                write!(formatter, "Evaluation timestamp cannot be negative")
            }
            Self::InvalidPolicy(message) => {
                write!(formatter, "Invalid trust policy: {message}")
            }
        }
    }
}

impl std::error::Error for ArchiveKeyValidationError {}

/// Validates archive-signing-key metadata against a trust policy.
pub struct ArchiveKeyValidator<'a> {
    policy: &'a ArchiveTrustPolicy,
}

impl<'a> ArchiveKeyValidator<'a> {
    /// Creates a validator using the supplied trust policy.
    pub fn new(
        policy: &'a ArchiveTrustPolicy,
    ) -> Result<Self, ArchiveKeyValidationError> {
        policy
            .validate()
            .map_err(ArchiveKeyValidationError::InvalidPolicy)?;

        Ok(Self { policy })
    }

    /// Validates metadata and trust at a specific Unix timestamp.
    pub fn validate(
        &self,
        metadata: &ArchiveKeyMetadata,
        timestamp: i64,
    ) -> Result<
        ArchiveKeyValidationReport,
        ArchiveKeyValidationError,
    > {
        if timestamp < 0 {
            return Err(ArchiveKeyValidationError::InvalidTimestamp);
        }

        metadata
            .validate()
            .map_err(ArchiveKeyValidationError::InvalidMetadata)?;

        let mut findings = Vec::new();

        let lifecycle_valid = metadata.is_usable_at(timestamp);

        if metadata.status == ArchiveKeyStatus::Revoked {
            findings.push(ArchiveKeyValidationFinding::RevokedKey);
        } else if metadata.status != ArchiveKeyStatus::Active {
            findings.push(ArchiveKeyValidationFinding::InactiveKey);
        }

        let outside_validity_period =
            metadata.valid_from_unix.is_some_and(|start| timestamp < start)
                || metadata.valid_until_unix.is_some_and(|end| timestamp >= end);

        if outside_validity_period {
            findings.push(
                ArchiveKeyValidationFinding::OutsideValidityPeriod,
            );
        }

        let identity = SignatureIdentity {
            key_id: metadata.key_id.clone(),
            algorithm_id: metadata.algorithm_id.clone(),
            key_strength_bits: metadata.key_strength_bits,
            revoked: metadata.status == ArchiveKeyStatus::Revoked,
        };

        let trust_decision = self.policy.evaluate(Some(&identity));

        let trusted = match trust_decision {
            TrustDecision::Trusted { .. } => true,
            TrustDecision::Rejected { reason } => {
                findings.push(map_trust_rejection(reason));
                false
            }
        };

        let report = ArchiveKeyValidationReport {
            key_id: metadata.key_id.clone(),
            metadata_valid: true,
            lifecycle_valid,
            trusted,
            evaluated_at_unix: timestamp,
            findings,
        };

        Ok(report)
    }
}

/// Maps a trust-policy rejection to a validation finding.
fn map_trust_rejection(
    reason: TrustRejectionReason,
) -> ArchiveKeyValidationFinding {
    match reason {
        TrustRejectionReason::MissingSignature => {
            ArchiveKeyValidationFinding::TrustPolicyRejected
        }
        TrustRejectionReason::UntrustedKey => {
            ArchiveKeyValidationFinding::UntrustedKey
        }
        TrustRejectionReason::UnsupportedAlgorithm => {
            ArchiveKeyValidationFinding::UnsupportedAlgorithm
        }
        TrustRejectionReason::InsufficientKeyStrength => {
            ArchiveKeyValidationFinding::InsufficientKeyStrength
        }
        TrustRejectionReason::RevokedKey => {
            ArchiveKeyValidationFinding::RevokedKey
        }
        TrustRejectionReason::InvalidSignatureIdentity => {
            ArchiveKeyValidationFinding::TrustPolicyRejected
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn sample_policy() -> ArchiveTrustPolicy {
        ArchiveTrustPolicy::new(
            ["research-key-001".to_owned()]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            ["ed25519".to_owned()]
                .into_iter()
                .collect::<BTreeSet<_>>(),
        )
    }

    fn sample_metadata() -> ArchiveKeyMetadata {
        ArchiveKeyMetadata {
            key_id: "research-key-001".to_owned(),
            algorithm_id: "ed25519".to_owned(),
            public_key_fingerprint:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            key_strength_bits: 256,
            status: ArchiveKeyStatus::Active,
            created_at_unix: 1_700_000_000,
            valid_from_unix: Some(1_700_000_100),
            valid_until_unix: Some(2_000_000_000),
            owner: Some("VERITAS Research".to_owned()),
            description: Some("Research signing key".to_owned()),
        }
    }

    #[test]
    fn accepts_valid_trusted_key() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let report = validator
            .validate(&sample_metadata(), 1_800_000_000)
            .unwrap();

        assert!(report.is_valid());
        assert!(report.metadata_valid);
        assert!(report.lifecycle_valid);
        assert!(report.trusted);
    }

    #[test]
    fn rejects_untrusted_key() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.key_id = "unknown-key".to_owned();

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.is_valid());
        assert!(!report.trusted);
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::UntrustedKey
            )
        );
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.algorithm_id = "unknown-algorithm".to_owned();

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.trusted);
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::UnsupportedAlgorithm
            )
        );
    }

    #[test]
    fn rejects_revoked_key() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Revoked;

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.lifecycle_valid);
        assert!(!report.trusted);
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::RevokedKey
            )
        );
    }

    #[test]
    fn rejects_suspended_key() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Suspended;

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.is_valid());
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::InactiveKey
            )
        );
    }

    #[test]
    fn rejects_expired_key() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let report = validator
            .validate(&sample_metadata(), 2_000_000_000)
            .unwrap();

        assert!(!report.lifecycle_valid);
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::OutsideValidityPeriod
            )
        );
    }

    #[test]
    fn rejects_key_before_validity_start() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let report = validator
            .validate(&sample_metadata(), 1_700_000_050)
            .unwrap();

        assert!(!report.lifecycle_valid);
    }

    #[test]
    fn rejects_insufficient_key_strength() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.key_strength_bits = 64;

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.trusted);
        assert!(
            report.findings.contains(
                &ArchiveKeyValidationFinding::InsufficientKeyStrength
            )
        );
    }

    #[test]
    fn rejects_negative_timestamp() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        assert_eq!(
            validator.validate(&sample_metadata(), -1),
            Err(ArchiveKeyValidationError::InvalidTimestamp)
        );
    }

    #[test]
    fn rejects_invalid_policy() {
        let policy = ArchiveTrustPolicy::new(
            BTreeSet::new(),
            ["ed25519".to_owned()].into_iter().collect(),
        );

        assert!(ArchiveKeyValidator::new(&policy).is_err());
    }

    #[test]
    fn report_can_be_serialized() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let report = validator
            .validate(&sample_metadata(), 1_800_000_000)
            .unwrap();

        let json = serde_json::to_string(&report).unwrap();

        let decoded: ArchiveKeyValidationReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, decoded);
    }

    #[test]
    fn report_is_not_valid_when_any_check_fails() {
        let policy = sample_policy();
        let validator = ArchiveKeyValidator::new(&policy).unwrap();

        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Suspended;

        let report = validator
            .validate(&metadata, 1_800_000_000)
            .unwrap();

        assert!(!report.is_valid());
    }
}
