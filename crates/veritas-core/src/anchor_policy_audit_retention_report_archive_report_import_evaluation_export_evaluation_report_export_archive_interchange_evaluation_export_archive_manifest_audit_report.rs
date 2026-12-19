#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry-wide audit reports for archive manifest verification.

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_registry::{
    EvaluationExportArchiveManifestRegistry,
    EvaluationExportArchiveManifestRegistryError,
};

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_verifier::{
    ArchiveManifestVerificationReport,
    ArchiveManifestVerificationStatus,
    EvaluationExportArchiveManifestVerifier,
};

/// Current archive manifest audit report version.
pub const EVALUATION_EXPORT_ARCHIVE_MANIFEST_AUDIT_REPORT_VERSION: u32 = 1;

/// Overall outcome of a registry-wide manifest audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveManifestAuditStatus {
    /// Every registered manifest was verified.
    Passed,

    /// At least one registered manifest failed verification.
    Failed,

    /// The registry contained no manifests.
    Empty,
}

/// Registry-wide archive manifest audit report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationExportArchiveManifestAuditReport {
    /// Report format version.
    pub version: u32,

    /// Registry revision inspected by the audit.
    pub registry_revision: u64,

    /// Number of manifests inspected.
    pub total_manifests: usize,

    /// Number of successfully verified manifests.
    pub verified_manifests: usize,

    /// Number of failed verifications.
    pub failed_manifests: usize,

    /// Overall audit outcome.
    pub status: ArchiveManifestAuditStatus,

    /// Individual verification results.
    pub reports: Vec<ArchiveManifestVerificationReport>,
}

impl EvaluationExportArchiveManifestAuditReport {
    /// Creates an audit report from individual verification results.
    pub fn from_reports(
        registry_revision: u64,
        reports: Vec<ArchiveManifestVerificationReport>,
    ) -> Self {
        let total_manifests = reports.len();

        let verified_manifests = reports
            .iter()
            .filter(|report| {
                report.status == ArchiveManifestVerificationStatus::Verified
            })
            .count();

        let failed_manifests = total_manifests - verified_manifests;

        let status = if total_manifests == 0 {
            ArchiveManifestAuditStatus::Empty
        } else if failed_manifests == 0 {
            ArchiveManifestAuditStatus::Passed
        } else {
            ArchiveManifestAuditStatus::Failed
        };

        Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_AUDIT_REPORT_VERSION,
            registry_revision,
            total_manifests,
            verified_manifests,
            failed_manifests,
            status,
            reports,
        }
    }

    /// Returns whether every manifest passed verification.
    pub fn is_successful(&self) -> bool {
        self.status == ArchiveManifestAuditStatus::Passed
    }

    /// Returns the verification success ratio.
    ///
    /// An empty report has no measurable success ratio and returns `None`.
    pub fn success_ratio(&self) -> Option<f64> {
        if self.total_manifests == 0 {
            return None;
        }

        Some(
            self.verified_manifests as f64
                / self.total_manifests as f64,
        )
    }
}

/// Errors raised during registry-wide manifest auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveManifestAuditError {
    /// The manifest registry is invalid.
    InvalidRegistry(EvaluationExportArchiveManifestRegistryError),
}

impl From<EvaluationExportArchiveManifestRegistryError>
    for ArchiveManifestAuditError
{
    fn from(
        value: EvaluationExportArchiveManifestRegistryError,
    ) -> Self {
        Self::InvalidRegistry(value)
    }
}

/// Performs registry-wide manifest verification.
#[derive(Debug, Default, Clone, Copy)]
pub struct EvaluationExportArchiveManifestAuditor;

impl EvaluationExportArchiveManifestAuditor {
    /// Audits all registered manifests against supplied archive content.
    ///
    /// Content is supplied as `(archive_id, bytes)` pairs. Missing content
    /// generates a failed verification report for the corresponding
    /// registered manifest.
    pub fn audit(
        &self,
        registry: &EvaluationExportArchiveManifestRegistry,
        contents: &[(String, Vec<u8>)],
    ) -> Result<
        EvaluationExportArchiveManifestAuditReport,
        ArchiveManifestAuditError,
    > {
        registry.validate()?;

        let verifier = EvaluationExportArchiveManifestVerifier;
        let mut reports = Vec::with_capacity(registry.len());

        for (archive_id, manifest) in registry.entries() {
            let report = match contents
                .iter()
                .find(|(provided_id, _)| provided_id == archive_id)
            {
                Some((_, content)) => {
                    EvaluationExportArchiveManifestVerifier::verify_manifest(
                        manifest,
                        content,
                    )
                }
                None => {
                    ArchiveManifestVerificationReport::failed(
                        archive_id.clone(),
                        "Archive content was not supplied for verification.",
                    )
                }
            };

            reports.push(report);
        }

        // Keep the verifier construction explicit: the audit and individual
        // verification service share the same verification implementation.
        let _ = verifier;

        Ok(EvaluationExportArchiveManifestAuditReport::from_reports(
            registry.revision,
            reports,
        ))
    }
}
