#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Versioned export envelope for archive interchange evaluation reports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluator::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
};

/// Current export envelope version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_VERSION: u32 = 1;

/// Serializable interchange evaluation report export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport {
    version: u32,
    exported_at_unix_ms: u64,
    report: RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport {
    /// Creates a validated evaluation report export.
    pub fn create(
        report: RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
        exported_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError> {
        report.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::InvalidReport(
                error.to_string(),
            )
        })?;

        Ok(Self {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_VERSION,
            exported_at_unix_ms,
            report,
        })
    }

    /// Returns the export format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the export timestamp.
    pub fn exported_at_unix_ms(&self) -> u64 {
        self.exported_at_unix_ms
    }

    /// Returns the exported report.
    pub fn report(
        &self,
    ) -> &RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
        &self.report
    }

    /// Returns the total number of collections.
    pub fn total_collections(&self) -> usize {
        self.report.total_collections()
    }

    /// Returns the number of valid collections.
    pub fn valid_collections(&self) -> usize {
        self.report.valid_collections()
    }

    /// Returns the number of invalid collections.
    pub fn invalid_collections(&self) -> usize {
        self.report.invalid_collections()
    }

    /// Validates the export envelope and its report.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError> {
        if self.version
            != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_VERSION
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        self.report.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::InvalidReport(
                error.to_string(),
            )
        })
    }

    /// Serializes the export to JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an export from JSON.
    pub fn from_json(
        input: &str,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError> {
        let export: Self = serde_json::from_str(input).map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::Deserialization(
                error.to_string(),
            )
        })?;

        export.validate()?;
        Ok(export)
    }
}

/// Errors produced by evaluation report export operations.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError {
    /// The export format version is unsupported.
    #[error("unsupported export version: {0}")]
    UnsupportedVersion(u32),

    /// The embedded report is invalid.
    #[error("invalid evaluation report: {0}")]
    InvalidReport(String),

    /// JSON serialization failed.
    #[error("serialization failed: {0}")]
    Serialization(String),

    /// JSON deserialization failed.
    #[error("deserialization failed: {0}")]
    Deserialization(String),
}
