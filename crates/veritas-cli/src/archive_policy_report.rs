//! Structured reports for archive verification policy evaluations.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::archive_verification_policy::{
    PolicyEvaluation,
    PolicySeverity,
};

pub const POLICY_REPORT_SCHEMA_VERSION: u32 = 1;

/// Final status of a policy evaluation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReportStatus {
    Passed,
    Failed,
    PassedWithWarnings,
}

/// Summary of findings in a policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyReportSummary {
    pub total_findings: usize,
    pub errors: usize,
    pub warnings: usize,
}

/// Machine-readable archive verification policy report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivePolicyReport {
    pub schema_version: u32,
    pub report_id: String,
    pub policy_id: String,
    pub status: PolicyReportStatus,
    pub summary: PolicyReportSummary,
    pub evaluation: PolicyEvaluation,
}

impl ArchivePolicyReport {
    /// Builds a report from a completed policy evaluation.
    pub fn from_evaluation(
        report_id: impl Into<String>,
        evaluation: PolicyEvaluation,
    ) -> Result<Self, PolicyReportError> {
        let report_id = report_id.into();

        if report_id.trim().is_empty() {
            return Err(PolicyReportError::EmptyReportId);
        }

        if evaluation.policy_id.trim().is_empty() {
            return Err(PolicyReportError::EmptyPolicyId);
        }

        let errors = evaluation.error_count();
        let warnings = evaluation.warning_count();

        let status = if errors > 0 {
            PolicyReportStatus::Failed
        } else if warnings > 0 {
            PolicyReportStatus::PassedWithWarnings
        } else {
            PolicyReportStatus::Passed
        };

        let summary = PolicyReportSummary {
            total_findings: evaluation.findings.len(),
            errors,
            warnings,
        };

        let report = Self {
            schema_version: POLICY_REPORT_SCHEMA_VERSION,
            report_id,
            policy_id: evaluation.policy_id.clone(),
            status,
            summary,
            evaluation,
        };

        report.validate()?;
        Ok(report)
    }

    /// Validates report structure and consistency.
    pub fn validate(&self) -> Result<(), PolicyReportError> {
        if self.schema_version != POLICY_REPORT_SCHEMA_VERSION {
            return Err(PolicyReportError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.report_id.trim().is_empty() {
            return Err(PolicyReportError::EmptyReportId);
        }

        if self.policy_id.trim().is_empty() {
            return Err(PolicyReportError::EmptyPolicyId);
        }

        if self.evaluation.policy_id != self.policy_id {
            return Err(PolicyReportError::PolicyIdMismatch);
        }

        let actual_errors = self.evaluation.error_count();
        let actual_warnings = self.evaluation.warning_count();
        let actual_total = self.evaluation.findings.len();

        if self.summary.errors != actual_errors
            || self.summary.warnings != actual_warnings
            || self.summary.total_findings != actual_total
        {
            return Err(PolicyReportError::SummaryMismatch);
        }

        let expected_status = if actual_errors > 0 {
            PolicyReportStatus::Failed
        } else if actual_warnings > 0 {
            PolicyReportStatus::PassedWithWarnings
        } else {
            PolicyReportStatus::Passed
        };

        if self.status != expected_status {
            return Err(PolicyReportError::StatusMismatch);
        }

        let expected_passed = actual_errors == 0;

        if self.evaluation.passed != expected_passed {
            return Err(PolicyReportError::EvaluationStatusMismatch);
        }

        Ok(())
    }

    pub fn is_successful(&self) -> bool {
        matches!(
            self.status,
            PolicyReportStatus::Passed
                | PolicyReportStatus::PassedWithWarnings
        )
    }

    pub fn error_count(&self) -> usize {
        self.summary.errors
    }

    pub fn warning_count(&self) -> usize {
        self.summary.warnings
    }

    pub fn has_finding(&self, code: &str) -> bool {
        self.evaluation
            .findings
            .iter()
            .any(|finding| finding.code == code)
    }

    pub fn findings_by_severity(
        &self,
        severity: PolicySeverity,
    ) -> usize {
        self.evaluation
            .findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count()
    }
}

/// Errors produced during policy report construction or validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyReportError {
    UnsupportedSchemaVersion(u32),
    EmptyReportId,
    EmptyPolicyId,
    PolicyIdMismatch,
    SummaryMismatch,
    StatusMismatch,
    EvaluationStatusMismatch,
}

impl fmt::Display for PolicyReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported policy report schema: {version}")
            }
            Self::EmptyReportId => {
                write!(formatter, "policy report identifier is empty")
            }
            Self::EmptyPolicyId => {
                write!(formatter, "policy identifier is empty")
            }
            Self::PolicyIdMismatch => {
                write!(formatter, "report and evaluation policy identifiers differ")
            }
            Self::SummaryMismatch => {
                write!(formatter, "policy report summary does not match findings")
            }
            Self::StatusMismatch => {
                write!(formatter, "policy report status does not match findings")
            }
            Self::EvaluationStatusMismatch => {
                write!(formatter, "evaluation passed flag does not match error findings")
            }
        }
    }
}

impl std::error::Error for PolicyReportError {}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::archive_verification_policy::{
        ArchiveVerificationPolicy,
        VerificationEvidence,
        evaluate_policy,
    };

    fn successful_evaluation() -> PolicyEvaluation {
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

        evaluate_policy(&policy, &evidence).unwrap()
    }

    fn failed_evaluation() -> PolicyEvaluation {
        let policy = ArchiveVerificationPolicy::strict("strict-v1");

        evaluate_policy(&policy, &VerificationEvidence::default()).unwrap()
    }

    #[test]
    fn creates_successful_report() {
        let report = ArchivePolicyReport::from_evaluation(
            "report-001",
            successful_evaluation(),
        )
        .unwrap();

        assert_eq!(report.status, PolicyReportStatus::Passed);
        assert!(report.is_successful());
        assert_eq!(report.error_count(), 0);
        assert!(report.validate().is_ok());
    }

    #[test]
    fn creates_failed_report() {
        let report = ArchivePolicyReport::from_evaluation(
            "report-002",
            failed_evaluation(),
        )
        .unwrap();

        assert_eq!(report.status, PolicyReportStatus::Failed);
        assert!(!report.is_successful());
        assert!(report.error_count() > 0);
    }

    #[test]
    fn rejects_empty_report_identifier() {
        let result = ArchivePolicyReport::from_evaluation(
            " ",
            successful_evaluation(),
        );

        assert_eq!(result, Err(PolicyReportError::EmptyReportId));
    }

    #[test]
    fn detects_summary_tampering() {
        let mut report = ArchivePolicyReport::from_evaluation(
            "report-003",
            successful_evaluation(),
        )
        .unwrap();

        report.summary.total_findings = 99;

        assert_eq!(
            report.validate(),
            Err(PolicyReportError::SummaryMismatch)
        );
    }

    #[test]
    fn detects_status_tampering() {
        let mut report = ArchivePolicyReport::from_evaluation(
            "report-004",
            successful_evaluation(),
        )
        .unwrap();

        report.status = PolicyReportStatus::Failed;

        assert_eq!(
            report.validate(),
            Err(PolicyReportError::StatusMismatch)
        );
    }

    #[test]
    fn detects_policy_identifier_mismatch() {
        let mut report = ArchivePolicyReport::from_evaluation(
            "report-005",
            successful_evaluation(),
        )
        .unwrap();

        report.policy_id = "different-policy".to_string();

        assert_eq!(
            report.validate(),
            Err(PolicyReportError::PolicyIdMismatch)
        );
    }

    #[test]
    fn serializes_and_deserializes_report() {
        let report = ArchivePolicyReport::from_evaluation(
            "report-006",
            successful_evaluation(),
        )
        .unwrap();

        let json = serde_json::to_string_pretty(&report).unwrap();
        let restored: ArchivePolicyReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn exposes_finding_queries() {
        let report = ArchivePolicyReport::from_evaluation(
            "report-007",
            failed_evaluation(),
        )
        .unwrap();

        assert!(report.has_finding("ARCHIVE_DIGEST_MISSING"));
        assert_eq!(
            report.findings_by_severity(PolicySeverity::Error),
            report.error_count()
        );
    }
}
