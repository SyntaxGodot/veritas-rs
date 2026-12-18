#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Versioned JSON export for export-registry evaluation reports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::{
    RetentionArchiveReportImportEvaluationExportEvaluationReport,
};

/// Current serialization format version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EXPORT_VERSION: u32 = 1;

/// Portable export of an export-registry evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportExport {
    version: u32,
    exported_at_unix_ms: u64,
    report: RetentionArchiveReportImportEvaluationExportEvaluationReport,
}

impl RetentionArchiveExportEvaluationReportExport {
    /// Creates a validated report export.
    pub fn create(
        report: RetentionArchiveReportImportEvaluationExportEvaluationReport,
        exported_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportExportError> {
        report.validate()?;

        let export = Self {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EXPORT_VERSION,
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

    /// Returns the embedded evaluation report.
    pub fn report(
        &self,
    ) -> &RetentionArchiveReportImportEvaluationExportEvaluationReport {
        &self.report
    }

    /// Returns the number of evaluated stores.
    pub fn total_stores(&self) -> usize {
        self.report.total_stores()
    }

    /// Returns the number of valid stores.
    pub fn valid_stores(&self) -> usize {
        self.report.valid_stores()
    }

    /// Returns the number of invalid stores.
    pub fn invalid_stores(&self) -> usize {
        self.report.invalid_stores()
    }

    /// Returns the total number of exports.
    pub fn total_exports(&self) -> usize {
        self.report.total_exports()
    }

    /// Validates the export and embedded report.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportError> {
        if self.version != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EXPORT_VERSION {
            return Err(
                RetentionArchiveExportEvaluationReportExportError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        self.report.validate()?;
        Ok(())
    }

    /// Serializes the export to pretty JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveExportEvaluationReportExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveExportEvaluationReportExportError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an export from JSON.
    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportExportError> {
        let export: Self = serde_json::from_str(json).map_err(|error| {
            RetentionArchiveExportEvaluationReportExportError::Serialization(
                error.to_string(),
            )
        })?;

        export.validate()?;
        Ok(export)
    }
}

/// Errors produced by export-registry evaluation report serialization.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportError {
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

impl From<
    crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::RetentionArchiveReportImportEvaluationExportEvaluationError,
> for RetentionArchiveExportEvaluationReportExportError {
    fn from(
        error: crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::RetentionArchiveReportImportEvaluationExportEvaluationError,
    ) -> Self {
        Self::InvalidReport(error.to_string())
    }
}
