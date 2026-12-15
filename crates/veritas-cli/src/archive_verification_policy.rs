//! Verification policy engine for VERITAS archives.

use std::fmt;

use serde::{Deserialize, Serialize};

pub const VERIFICATION_POLICY_SCHEMA_VERSION: u32 = 1;

/// Severity assigned to a failed verification requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySeverity {
    Warning,
    Error,
}

/// Verification requirements that can be enabled independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRequirements {
    pub verify_archive_digest: bool,
    pub require_signature: bool,
    pub require_trusted_signing_key: bool,
    pub require_valid_provenance: bool,
    pub require_valid_manifest: bool,
    pub require_valid_audit_chain: bool,
    pub require_reproducibility_metadata: bool,
    pub reject_unknown_manifest_files: bool,
}

/// Policy governing archive verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveVerificationPolicy {
    pub schema_version: u32,
    pub policy_id: String,
    pub description: String,
    pub requirements: VerificationRequirements,
    pub failure_severity: PolicySeverity,
    pub allow_unsigned_archives: bool,
    pub allow_untrusted_signing_keys: bool,
    pub allow_missing_provenance: bool,
    pub allow_missing_manifest: bool,
    pub allow_missing_audit_chain: bool,
}

impl ArchiveVerificationPolicy {
    /// Creates a strict policy suitable for controlled verification.
    pub fn strict(policy_id: impl Into<String>) -> Self {
        Self {
            schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
            policy_id: policy_id.into(),
            description: "Strict archive verification policy".to_string(),
            requirements: VerificationRequirements {
                verify_archive_digest: true,
                require_signature: true,
                require_trusted_signing_key: true,
                require_valid_provenance: true,
                require_valid_manifest: true,
                require_valid_audit_chain: true,
                require_reproducibility_metadata: true,
                reject_unknown_manifest_files: true,
            },
            failure_severity: PolicySeverity::Error,
            allow_unsigned_archives: false,
            allow_untrusted_signing_keys: false,
            allow_missing_provenance: false,
            allow_missing_manifest: false,
            allow_missing_audit_chain: false,
        }
    }

    /// Creates a permissive policy for exploratory archive inspection.
    pub fn permissive(policy_id: impl Into<String>) -> Self {
        Self {
            schema_version: VERIFICATION_POLICY_SCHEMA_VERSION,
            policy_id: policy_id.into(),
            description: "Permissive archive inspection policy".to_string(),
            requirements: VerificationRequirements {
                verify_archive_digest: true,
                require_signature: false,
                require_trusted_signing_key: false,
                require_valid_provenance: false,
                require_valid_manifest: false,
                require_valid_audit_chain: false,
                require_reproducibility_metadata: false,
                reject_unknown_manifest_files: false,
            },
            failure_severity: PolicySeverity::Warning,
            allow_unsigned_archives: true,
            allow_untrusted_signing_keys: true,
            allow_missing_provenance: true,
            allow_missing_manifest: true,
            allow_missing_audit_chain: true,
        }
    }

    pub fn validate(&self) -> Result<(), VerificationPolicyError> {
        if self.schema_version != VERIFICATION_POLICY_SCHEMA_VERSION {
            return Err(
                VerificationPolicyError::UnsupportedSchemaVersion(
                    self.schema_version,
                ),
            );
        }

        if self.policy_id.trim().is_empty() {
            return Err(VerificationPolicyError::EmptyPolicyId);
        }

        if self.description.trim().is_empty() {
            return Err(VerificationPolicyError::EmptyDescription);
        }

        if self.requirements.require_trusted_signing_key
            && !self.requirements.require_signature
        {
            return Err(
                VerificationPolicyError::TrustedKeyRequiresSignature,
            );
        }

        if self.requirements.require_signature
            && self.allow_unsigned_archives
        {
            return Err(
                VerificationPolicyError::ConflictingSignatureSettings,
            );
        }

        if self.requirements.require_trusted_signing_key
            && self.allow_untrusted_signing_keys
        {
            return Err(
                VerificationPolicyError::ConflictingTrustSettings,
            );
        }

        if self.requirements.require_valid_provenance
            && self.allow_missing_provenance
        {
            return Err(
                VerificationPolicyError::ConflictingProvenanceSettings,
            );
        }

        if self.requirements.require_valid_manifest
            && self.allow_missing_manifest
        {
            return Err(
                VerificationPolicyError::ConflictingManifestSettings,
            );
        }

        if self.requirements.require_valid_audit_chain
            && self.allow_missing_audit_chain
        {
            return Err(
                VerificationPolicyError::ConflictingAuditSettings,
            );
        }

        Ok(())
    }

    pub fn is_strict(&self) -> bool {
        self.failure_severity == PolicySeverity::Error
            && self.requirements.verify_archive_digest
            && self.requirements.require_signature
            && self.requirements.require_trusted_signing_key
            && self.requirements.require_valid_provenance
            && self.requirements.require_valid_manifest
            && self.requirements.require_valid_audit_chain
            && self.requirements.require_reproducibility_metadata
            && self.requirements.reject_unknown_manifest_files
    }
}

/// Evidence presented to the policy engine.
///
/// These are verification outcomes, not raw archive data. The caller must
/// calculate them using the corresponding verification modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationEvidence {
    pub archive_digest_valid: Option<bool>,
    pub signature_present: bool,
    pub signature_valid: Option<bool>,
    pub signing_key_trusted: Option<bool>,
    pub provenance_present: bool,
    pub provenance_valid: Option<bool>,
    pub manifest_present: bool,
    pub manifest_valid: Option<bool>,
    pub audit_chain_present: bool,
    pub audit_chain_valid: Option<bool>,
    pub reproducibility_metadata_present: bool,
    pub unknown_manifest_files_present: bool,
}

impl Default for VerificationEvidence {
    fn default() -> Self {
        Self {
            archive_digest_valid: None,
            signature_present: false,
            signature_valid: None,
            signing_key_trusted: None,
            provenance_present: false,
            provenance_valid: None,
            manifest_present: false,
            manifest_valid: None,
            audit_chain_present: false,
            audit_chain_valid: None,
            reproducibility_metadata_present: false,
            unknown_manifest_files_present: false,
        }
    }
}

/// A single policy evaluation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFinding {
    pub code: String,
    pub message: String,
    pub severity: PolicySeverity,
}

/// Result of evaluating an archive against a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub policy_id: String,
    pub passed: bool,
    pub findings: Vec<PolicyFinding>,
}

impl PolicyEvaluation {
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == PolicySeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == PolicySeverity::Warning)
            .count()
    }
}

/// Evaluates evidence against the configured policy.
///
/// Missing required evidence is treated as a failure. A permissive policy
/// may downgrade failures to warnings, but does not turn invalid evidence
/// into valid evidence.
pub fn evaluate_policy(
    policy: &ArchiveVerificationPolicy,
    evidence: &VerificationEvidence,
) -> Result<PolicyEvaluation, VerificationPolicyError> {
    policy.validate()?;

    let mut findings = Vec::new();

    let severity = policy.failure_severity;

    let mut record = |code: &str, message: &str| {
        findings.push(PolicyFinding {
            code: code.to_string(),
            message: message.to_string(),
            severity,
        });
    };

    if policy.requirements.verify_archive_digest {
        match evidence.archive_digest_valid {
            Some(true) => {}
            Some(false) => {
                record("ARCHIVE_DIGEST_INVALID", "Archive digest verification failed");
            }
            None => {
                record("ARCHIVE_DIGEST_MISSING", "Archive digest evidence is missing");
            }
        }
    }

    if policy.requirements.require_signature {
        if !evidence.signature_present {
            if !policy.allow_unsigned_archives {
                record("SIGNATURE_MISSING", "A signature is required but absent");
            }
        } else {
            match evidence.signature_valid {
                Some(true) => {}
                Some(false) => {
                    record("SIGNATURE_INVALID", "Archive signature is invalid");
                }
                None => {
                    record("SIGNATURE_UNVERIFIED", "Signature verification evidence is missing");
                }
            }
        }
    }

    if policy.requirements.require_trusted_signing_key {
        match evidence.signing_key_trusted {
            Some(true) => {}
            Some(false) => {
                record("SIGNING_KEY_UNTRUSTED", "Signing key is not trusted");
            }
            None => {
                record("SIGNING_KEY_TRUST_UNKNOWN", "Signing key trust evidence is missing");
            }
        }
    }

    if policy.requirements.require_valid_provenance {
        if !evidence.provenance_present {
            if !policy.allow_missing_provenance {
                record("PROVENANCE_MISSING", "Archive provenance is required");
            }
        } else {
            match evidence.provenance_valid {
                Some(true) => {}
                Some(false) => {
                    record("PROVENANCE_INVALID", "Archive provenance is invalid");
                }
                None => {
                    record("PROVENANCE_UNVERIFIED", "Provenance validation evidence is missing");
                }
            }
        }
    }

    if policy.requirements.require_valid_manifest {
        if !evidence.manifest_present {
            if !policy.allow_missing_manifest {
                record("MANIFEST_MISSING", "Archive manifest is required");
            }
        } else {
            match evidence.manifest_valid {
                Some(true) => {}
                Some(false) => {
                    record("MANIFEST_INVALID", "Archive manifest is invalid");
                }
                None => {
                    record("MANIFEST_UNVERIFIED", "Manifest validation evidence is missing");
                }
            }
        }
    }

    if policy.requirements.require_valid_audit_chain {
        if !evidence.audit_chain_present {
            if !policy.allow_missing_audit_chain {
                record("AUDIT_CHAIN_MISSING", "Audit chain is required");
            }
        } else {
            match evidence.audit_chain_valid {
                Some(true) => {}
                Some(false) => {
                    record("AUDIT_CHAIN_INVALID", "Audit chain verification failed");
                }
                None => {
                    record("AUDIT_CHAIN_UNVERIFIED", "Audit chain verification evidence is missing");
                }
            }
        }
    }

    if policy.requirements.require_reproducibility_metadata
        && !evidence.reproducibility_metadata_present
    {
        record(
            "REPRODUCIBILITY_METADATA_MISSING",
            "Reproducibility metadata is required",
        );
    }

    if policy.requirements.reject_unknown_manifest_files
        && evidence.unknown_manifest_files_present
    {
        record(
            "UNKNOWN_MANIFEST_FILES",
            "Unrecognized files were found in the archive",
        );
    }

    let passed = findings
        .iter()
        .all(|finding| finding.severity != PolicySeverity::Error);

    Ok(PolicyEvaluation {
        policy_id: policy.policy_id.clone(),
        passed,
        findings,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationPolicyError {
    UnsupportedSchemaVersion(u32),
    EmptyPolicyId,
    EmptyDescription,
    TrustedKeyRequiresSignature,
    ConflictingSignatureSettings,
    ConflictingTrustSettings,
    ConflictingProvenanceSettings,
    ConflictingManifestSettings,
    ConflictingAuditSettings,
}

impl fmt::Display for VerificationPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported verification policy schema: {version}")
            }
            Self::EmptyPolicyId => write!(formatter, "policy identifier is empty"),
            Self::EmptyDescription => write!(formatter, "policy description is empty"),
            Self::TrustedKeyRequiresSignature => {
                write!(formatter, "trusted-key requirement requires signature verification")
            }
            Self::ConflictingSignatureSettings => {
                write!(formatter, "required signatures conflict with unsigned archives being allowed")
            }
            Self::ConflictingTrustSettings => {
                write!(formatter, "trusted keys are required but untrusted keys are allowed")
            }
            Self::ConflictingProvenanceSettings => {
                write!(formatter, "required provenance conflicts with missing provenance being allowed")
            }
            Self::ConflictingManifestSettings => {
                write!(formatter, "required manifest conflicts with missing manifest being allowed")
            }
            Self::ConflictingAuditSettings => {
                write!(formatter, "required audit chain conflicts with missing audit chains being allowed")
            }
        }
    }
}

impl std::error::Error for VerificationPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_is_valid() {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");
        assert!(policy.validate().is_ok());
        assert!(policy.is_strict());
    }

    #[test]
    fn permissive_policy_is_valid() {
        let policy = ArchiveVerificationPolicy::permissive("inspection-v1");
        assert!(policy.validate().is_ok());
        assert!(!policy.is_strict());
    }

    #[test]
    fn strict_policy_rejects_missing_evidence() {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");
        let result = evaluate_policy(&policy, &VerificationEvidence::default())
            .unwrap();

        assert!(!result.passed);
        assert!(result.error_count() > 0);
    }

    #[test]
    fn complete_evidence_passes_strict_policy() {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");

        let evidence = VerificationEvidence {
            archive_digest_valid: Some(true),
            signature_present: true,
            signature_valid: Some(true),
            signing_key_trusted: Some(true),
            provenance_present: true,
            provenance_valid: Some(true),
            manifest_present: true,
            manifest_valid: Some(true),
            audit_chain_present: true,
            audit_chain_valid: Some(true),
            reproducibility_metadata_present: true,
            unknown_manifest_files_present: false,
        };

        let result = evaluate_policy(&policy, &evidence).unwrap();

        assert!(result.passed);
        assert_eq!(result.error_count(), 0);
    }

    #[test]
    fn permissive_policy_downgrades_digest_failure_to_warning() {
        let policy = ArchiveVerificationPolicy::permissive("inspection-v1");

        let evidence = VerificationEvidence {
            archive_digest_valid: Some(false),
            ..VerificationEvidence::default()
        };

        let result = evaluate_policy(&policy, &evidence).unwrap();

        assert!(result.passed);
        assert_eq!(result.warning_count(), 1);
        assert_eq!(result.error_count(), 0);
    }

    #[test]
    fn rejects_conflicting_signature_configuration() {
        let mut policy = ArchiveVerificationPolicy::strict("strict-v1");
        policy.allow_unsigned_archives = true;

        assert_eq!(
            policy.validate(),
            Err(VerificationPolicyError::ConflictingSignatureSettings)
        );
    }

    #[test]
    fn rejects_trusted_key_requirement_without_signature_requirement() {
        let mut policy = ArchiveVerificationPolicy::permissive("custom-v1");
        policy.requirements.require_trusted_signing_key = true;

        assert_eq!(
            policy.validate(),
            Err(VerificationPolicyError::TrustedKeyRequiresSignature)
        );
    }

    #[test]
    fn reports_untrusted_signing_key() {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");

        let evidence = VerificationEvidence {
            archive_digest_valid: Some(true),
            signature_present: true,
            signature_valid: Some(true),
            signing_key_trusted: Some(false),
            provenance_present: true,
            provenance_valid: Some(true),
            manifest_present: true,
            manifest_valid: Some(true),
            audit_chain_present: true,
            audit_chain_valid: Some(true),
            reproducibility_metadata_present: true,
            unknown_manifest_files_present: false,
        };

        let result = evaluate_policy(&policy, &evidence).unwrap();

        assert!(!result.passed);
        assert!(result.findings.iter().any(|finding| {
            finding.code == "SIGNING_KEY_UNTRUSTED"
        }));
    }

    #[test]
    fn evaluation_serializes_to_json() {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");
        let result = evaluate_policy(
            &policy,
            &VerificationEvidence::default(),
        )
        .unwrap();

        let json = serde_json::to_string(&result).unwrap();
        let restored: PolicyEvaluation =
            serde_json::from_str(&json).unwrap();

        assert_eq!(result, restored);
    }
}
