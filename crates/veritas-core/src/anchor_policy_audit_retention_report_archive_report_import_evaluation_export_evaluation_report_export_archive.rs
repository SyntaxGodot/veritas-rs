#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Versioned archive for evaluation-report exports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};

/// Current archive format version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_VERSION: u32 = 1;

/// Archived evaluation-report export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportExportArchive {
    version: u32,
    archive_id: String,
    archived_at_unix_ms: u64,
    export: RetentionArchiveExportEvaluationReportExport,
}

impl RetentionArchiveExportEvaluationReportExportArchive {
    /// Creates a validated archive.
    pub fn create(
        archive_id: impl Into<String>,
        export: RetentionArchiveExportEvaluationReportExport,
        archived_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportExportArchiveError> {
        let archive = Self {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_VERSION,
            archive_id: archive_id.into(),
            archived_at_unix_ms,
            export,
        };

        archive.validate()?;
        Ok(archive)
    }

    /// Returns the archive format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the archive identifier.
    pub fn archive_id(&self) -> &str {
        &self.archive_id
    }

    /// Returns the archive timestamp.
    pub fn archived_at_unix_ms(&self) -> u64 {
        self.archived_at_unix_ms
    }

    /// Returns the archived export.
    pub fn export(&self) -> &RetentionArchiveExportEvaluationReportExport {
        &self.export
    }

    /// Returns the number of evaluated stores.
    pub fn total_stores(&self) -> usize {
        self.export.total_stores()
    }

    /// Returns the number of valid stores.
    pub fn valid_stores(&self) -> usize {
        self.export.valid_stores()
    }

    /// Returns the number of invalid stores.
    pub fn invalid_stores(&self) -> usize {
        self.export.invalid_stores()
    }

    /// Validates the archive and its embedded export.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveError> {
        if self.version != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_VERSION {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.archive_id.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveError::EmptyArchiveId,
            );
        }

        self.export.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportExportArchiveError::InvalidExport(
                error.to_string(),
            )
        })?;

        Ok(())
    }

    /// Serializes the archive to pretty JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveExportEvaluationReportExportArchiveError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveExportEvaluationReportExportArchiveError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an archive from JSON.
    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportExportArchiveError> {
        let archive: Self = serde_json::from_str(json).map_err(|error| {
            RetentionArchiveExportEvaluationReportExportArchiveError::Serialization(
                error.to_string(),
            )
        })?;

        archive.validate()?;
        Ok(archive)
    }
}

/// Errors produced by evaluation-report export archives.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportArchiveError {
    /// The archive version is unsupported.
    #[error("unsupported archive version: {0}")]
    UnsupportedVersion(u32),

    /// The archive identifier is empty.
    #[error("archive identifier cannot be empty")]
    EmptyArchiveId,

    /// The embedded export is invalid.
    #[error("invalid embedded export: {0}")]
    InvalidExport(String),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
}
