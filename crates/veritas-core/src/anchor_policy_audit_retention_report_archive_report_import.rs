use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_export::{
    RetentionArchiveEvaluationReportExport,
    RetentionArchiveEvaluationReportExportError,
};
use crate::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
};

/// Schema version for retention archive report imports.
pub const RETENTION_ARCHIVE_REPORT_IMPORT_VERSION: u32 = 1;

/// A successfully validated imported evaluation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveEvaluationReportImport {
    version: u32,
    imported_at_unix_ms: u64,
    export: RetentionArchiveEvaluationReportExport,
}

impl RetentionArchiveEvaluationReportImport {
    /// Imports a report from an existing export.
    pub fn create(
        export: RetentionArchiveEvaluationReportExport,
        imported_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveEvaluationReportImportError> {
        if imported_at_unix_ms == 0 {
            return Err(
                RetentionArchiveEvaluationReportImportError::InvalidTimestamp,
            );
        }

        export
            .validate()
            .map_err(|error| {
                RetentionArchiveEvaluationReportImportError::InvalidExport(
                    error.to_string(),
                )
            })?;

        Ok(Self {
            version: RETENTION_ARCHIVE_REPORT_IMPORT_VERSION,
            imported_at_unix_ms,
            export,
        })
    }

    /// Returns the import schema version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the import timestamp.
    pub fn imported_at_unix_ms(&self) -> u64 {
        self.imported_at_unix_ms
    }

    /// Returns the original export.
    pub fn export(&self) -> &RetentionArchiveEvaluationReportExport {
        &self.export
    }

    /// Returns the imported report.
    pub fn report(&self) -> &RetentionArchiveEvaluationReport {
        self.export.report()
    }

    /// Validates the imported document.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportImportError> {
        if self.version != RETENTION_ARCHIVE_REPORT_IMPORT_VERSION {
            return Err(
                RetentionArchiveEvaluationReportImportError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.imported_at_unix_ms == 0 {
            return Err(
                RetentionArchiveEvaluationReportImportError::InvalidTimestamp,
            );
        }

        self.export
            .validate()
            .map_err(|error| {
                RetentionArchiveEvaluationReportImportError::InvalidExport(
                    error.to_string(),
                )
            })?;

        Ok(())
    }

    /// Serializes the import to JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveEvaluationReportImportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveEvaluationReportImportError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an import from JSON.
    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveEvaluationReportImportError> {
        let imported: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionArchiveEvaluationReportImportError::Serialization(
                    error.to_string(),
                )
            })?;

        imported.validate()?;
        Ok(imported)
    }
}

/// Errors produced while importing an evaluation report.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportImportError {
    /// The import timestamp is invalid.
    #[error("import timestamp must be greater than zero")]
    InvalidTimestamp,

    /// The document uses an unsupported schema version.
    #[error("unsupported import version: {0}")]
    UnsupportedVersion(u32),

    /// The embedded export failed validation.
    #[error("invalid report export: {0}")]
    InvalidExport(String),

    /// JSON serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
}

impl From<RetentionArchiveEvaluationReportExportError>
    for RetentionArchiveEvaluationReportImportError
{
    fn from(
        error: RetentionArchiveEvaluationReportExportError,
    ) -> Self {
        Self::InvalidExport(error.to_string())
    }
}
