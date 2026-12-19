#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Verification service for evaluation export archive manifests.

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest::{
    EvaluationExportArchiveManifest,
    EvaluationExportArchiveManifestError,
};

use super::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_manifest_registry::{
    EvaluationExportArchiveManifestRegistry,
    EvaluationExportArchiveManifestRegistryError,
};

/// Verification report format version.
pub const EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERIFICATION_VERSION: u32 = 1;

/// Outcome of an archive manifest verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveManifestVerificationStatus {
    /// Archive content matches its manifest.
    Verified,

    /// Archive content could not be verified.
    Failed,
}

/// Structured result of verifying one archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveManifestVerificationReport {
    /// Report format version.
    pub version: u32,

    /// Identifier of the archive being verified.
    pub archive_id: String,

    /// Verification outcome.
    pub status: ArchiveManifestVerificationStatus,

    /// Human-readable verification detail.
    pub detail: String,
}

impl ArchiveManifestVerificationReport {
    /// Creates a successful verification report.
    pub fn verified(archive_id: impl Into<String>) -> Self {
        Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERIFICATION_VERSION,
            archive_id: archive_id.into(),
            status: ArchiveManifestVerificationStatus::Verified,
            detail: "Archive content matches its registered manifest.".to_owned(),
        }
    }

    /// Creates a failed verification report.
    pub fn failed(
        archive_id: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERIFICATION_VERSION,
            archive_id: archive_id.into(),
            status: ArchiveManifestVerificationStatus::Failed,
            detail: detail.into(),
        }
    }

    /// Returns whether verification succeeded.
    pub fn is_verified(&self) -> bool {
        self.status == ArchiveManifestVerificationStatus::Verified
    }
}

/// Errors raised while locating a manifest for verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveManifestVerificationError {
    /// The registry is invalid.
    InvalidRegistry(EvaluationExportArchiveManifestRegistryError),

    /// No manifest exists for the requested archive.
    ManifestNotFound(String),

    /// The report version is unsupported.
    UnsupportedReportVersion(u32),
}

impl From<EvaluationExportArchiveManifestRegistryError>
    for ArchiveManifestVerificationError
{
    fn from(
        value: EvaluationExportArchiveManifestRegistryError,
    ) -> Self {
        Self::InvalidRegistry(value)
    }
}

/// Service for verifying archive content against registered manifests.
#[derive(Debug, Default, Clone, Copy)]
pub struct EvaluationExportArchiveManifestVerifier;

impl EvaluationExportArchiveManifestVerifier {
    /// Verifies content using a manifest from the registry.
    ///
    /// Content verification failures are represented in the returned report.
    /// Registry and lookup failures are returned as errors.
    pub fn verify(
        &self,
        registry: &EvaluationExportArchiveManifestRegistry,
        archive_id: &str,
        content: &[u8],
    ) -> Result<
        ArchiveManifestVerificationReport,
        ArchiveManifestVerificationError,
    > {
        registry.validate()?;

        let manifest = registry
            .get(archive_id)
            .ok_or_else(|| {
                ArchiveManifestVerificationError::ManifestNotFound(
                    archive_id.to_owned(),
                )
            })?;

        Ok(Self::verify_manifest(manifest, content))
    }

    /// Verifies content against an explicitly supplied manifest.
    pub fn verify_manifest(
        manifest: &EvaluationExportArchiveManifest,
        content: &[u8],
    ) -> ArchiveManifestVerificationReport {
        match manifest.verify_content(content) {
            Ok(()) => {
                ArchiveManifestVerificationReport::verified(
                    manifest.archive_id.clone(),
                )
            }
            Err(error) => {
                ArchiveManifestVerificationReport::failed(
                    manifest.archive_id.clone(),
                    Self::format_manifest_error(&error),
                )
            }
        }
    }

    fn format_manifest_error(
        error: &EvaluationExportArchiveManifestError,
    ) -> String {
        match error {
            EvaluationExportArchiveManifestError::DigestMismatch => {
                "Archive content digest does not match the manifest.".to_owned()
            }
            EvaluationExportArchiveManifestError::ContentLengthMismatch { .. } => {
                "Archive content length does not match the manifest.".to_owned()
            }
            EvaluationExportArchiveManifestError::ArchiveMetadataMismatch => {
                "Archive metadata does not match the manifest.".to_owned()
            }
            EvaluationExportArchiveManifestError::UnsupportedManifestVersion(version) => {
                format!("Unsupported manifest version: {version}.")
            }
            EvaluationExportArchiveManifestError::UnsupportedDigestAlgorithm(algorithm) => {
                format!("Unsupported digest algorithm: {algorithm}.")
            }
            EvaluationExportArchiveManifestError::InvalidDigest => {
                "Manifest contains an invalid content digest.".to_owned()
            }
            other => format!("Manifest verification failed: {other:?}."),
        }
    }
}
