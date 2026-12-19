#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Compact summaries for archive manifest audit reports.

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_audit_report::{
    ArchiveManifestAuditStatus,
    EvaluationExportArchiveManifestAuditReport,
};

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_verifier::{
    ArchiveManifestVerificationStatus,
};

/// Current audit summary format version.
pub const EVALUATION_EXPORT_ARCHIVE_MANIFEST_AUDIT_SUMMARY_VERSION: u32 = 1;

/// Compact summary of an archive manifest audit.
#[derive(Debug, Clone, PartialEq)]
pub struct EvaluationExportArchiveManifestAuditSummary {
    /// Summary format version.
    pub version: u32,

    /// Registry revision inspected.
    pub registry_revision: u64,

    /// Number of manifests inspected.
    pub total_manifests: usize,

    /// Number of successful verifications.
    pub verified_manifests: usize,

    /// Number of failed verifications.
    pub failed_manifests: usize,

    /// Verification success ratio, from zero to one.
    pub success_ratio: Option<f64>,

    /// Overall audit status.
    pub status: ArchiveManifestAuditStatus,

    /// Identifiers of manifests that failed verification.
    pub failed_archive_ids: Vec<String>,
}

impl EvaluationExportArchiveManifestAuditSummary {
    /// Builds a compact summary from a complete audit report.
    pub fn from_report(
        report: &EvaluationExportArchiveManifestAuditReport,
    ) -> Self {
        let failed_archive_ids = report
            .reports
            .iter()
            .filter(|entry| {
                entry.status == ArchiveManifestVerificationStatus::Failed
            })
            .map(|entry| entry.archive_id.clone())
            .collect();

        Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_AUDIT_SUMMARY_VERSION,
            registry_revision: report.registry_revision,
            total_manifests: report.total_manifests,
            verified_manifests: report.verified_manifests,
            failed_manifests: report.failed_manifests,
            success_ratio: report.success_ratio(),
            status: report.status,
            failed_archive_ids,
        }
    }

    /// Returns true when the audit passed without failures.
    pub fn is_successful(&self) -> bool {
        self.status == ArchiveManifestAuditStatus::Passed
            && self.failed_manifests == 0
    }

    /// Returns true when the audit contains failed manifests.
    pub fn has_failures(&self) -> bool {
        self.failed_manifests > 0
    }

    /// Validates summary counters and failure identifiers.
    pub fn validate(&self) -> Result<(), AuditSummaryError> {
        if self.version != EVALUATION_EXPORT_ARCHIVE_MANIFEST_AUDIT_SUMMARY_VERSION {
            return Err(AuditSummaryError::UnsupportedVersion(self.version));
        }

        if self.verified_manifests + self.failed_manifests
            != self.total_manifests
        {
            return Err(AuditSummaryError::InconsistentCounters);
        }

        if self.failed_archive_ids.len() != self.failed_manifests {
            return Err(AuditSummaryError::InconsistentFailureIdentifiers);
        }

        match self.status {
            ArchiveManifestAuditStatus::Passed
                if self.total_manifests == 0 || self.failed_manifests != 0 =>
            {
                Err(AuditSummaryError::InconsistentStatus)
            }
            ArchiveManifestAuditStatus::Failed
                if self.failed_manifests == 0 =>
            {
                Err(AuditSummaryError::InconsistentStatus)
            }
            ArchiveManifestAuditStatus::Empty
                if self.total_manifests != 0 =>
            {
                Err(AuditSummaryError::InconsistentStatus)
            }
            _ => Ok(()),
        }
    }
}

/// Errors raised while validating an audit summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditSummaryError {
    /// The summary version is unsupported.
    UnsupportedVersion(u32),

    /// Verification counters do not add up.
    InconsistentCounters,

    /// Failed archive identifiers do not match the failure count.
    InconsistentFailureIdentifiers,

    /// The overall status contradicts the counters.
    InconsistentStatus,
}
