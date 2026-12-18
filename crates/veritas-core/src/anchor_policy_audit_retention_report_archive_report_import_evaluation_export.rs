#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Versioned JSON export for archive report import evaluations.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluator::{
    RetentionArchiveReportImportEvaluationError,
    RetentionArchiveReportImportEvaluationReport,
};

/// Current export format version.
pub const RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_VERSION: u32 = 1;

/// A portable export of an import evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportImportEvaluationExport {
    version: u32,
    exported_at_unix_ms: u64,
    report: RetentionArchiveReportImportEvaluationReport,
}

impl RetentionArchiveReportImportEvaluationExport {
    /// Creates a validated export.
    pub fn create(
        report: RetentionArchiveReportImportEvaluationReport,
        exported_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveReportImportEvaluationExportError> {
        report.validate()?;

        let export = Self {
            version: RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_VERSION,
            exported_at_unix_ms,
            report,
        };

        export.validate()?;
        Ok(export)
    }

    /// Returns the export format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the export timestamp.
    pub fn exported_at_unix_ms(&self) -> u64 {
        self.exported_at_unix_ms
    }

    /// Returns the exported evaluation report.
    pub fn report(&self) -> &RetentionArchiveReportImportEvaluationReport {
        &self.report
    }

    /// Validates the export and its embedded report.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportError> {
        if self.version != RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_VERSION {
            return Err(
                RetentionArchiveReportImportEvaluationExportError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        self.report.validate()?;
        Ok(())
    }

    /// Serializes the export to JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveReportImportEvaluationExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveReportImportEvaluationExportError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an export from JSON.
    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveReportImportEvaluationExportError> {
        let export: Self = serde_json::from_str(json).map_err(|error| {
            RetentionArchiveReportImportEvaluationExportError::Serialization(
                error.to_string(),
            )
        })?;

        export.validate()?;
        Ok(export)
    }

    /// Returns the exported report's registry name.
    pub fn registry_name(&self) -> &str {
        self.report.registry_name()
    }

    /// Returns the number of evaluated imports.
    pub fn total_imports(&self) -> usize {
        self.report.total_imports()
    }

    /// Returns the number of valid imports.
    pub fn valid_imports(&self) -> usize {
        self.report.valid_imports()
    }

    /// Returns the number of invalid imports.
    pub fn invalid_imports(&self) -> usize {
        self.report.invalid_imports()
    }
}

/// Errors produced while exporting import evaluation reports.
#[derive(Debug, Error)]
pub enum RetentionArchiveReportImportEvaluationExportError {
    /// The export format version is unsupported.
    #[error("unsupported export version: {0}")]
    UnsupportedVersion(u32),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// The embedded evaluation report is invalid.
    #[error("invalid evaluation report: {0}")]
    InvalidReport(String),
}

impl From<RetentionArchiveReportImportEvaluationError>
    for RetentionArchiveReportImportEvaluationExportError
{
    fn from(error: RetentionArchiveReportImportEvaluationError) -> Self {
        Self::InvalidReport(error.to_string())
    }
}
