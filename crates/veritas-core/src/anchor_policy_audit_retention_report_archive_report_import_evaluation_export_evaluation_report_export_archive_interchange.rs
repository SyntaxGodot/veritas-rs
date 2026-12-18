#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Versioned JSON interchange for evaluation-report export archives.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
};

/// Current interchange format version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_VERSION: u32 = 1;

/// Serializable envelope for an evaluation-report export archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchange {
    version: u32,
    archive: RetentionArchiveExportEvaluationReportExportArchive,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchange {
    /// Creates an interchange envelope from a validated archive.
    pub fn new(
        archive: RetentionArchiveExportEvaluationReportExportArchive,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeError> {
        archive.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeError::InvalidArchive(
                error.to_string(),
            )
        })?;

        Ok(Self {
            version:
                RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_VERSION,
            archive,
        })
    }

    /// Returns the interchange version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the archived report export.
    pub fn archive(&self) -> &RetentionArchiveExportEvaluationReportExportArchive {
        &self.archive
    }

    /// Consumes the envelope and returns its archive.
    pub fn into_archive(
        self,
    ) -> RetentionArchiveExportEvaluationReportExportArchive {
        self.archive
    }

    /// Validates the interchange envelope.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeError> {
        if self.version
            != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_VERSION
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        self.archive.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeError::InvalidArchive(
                error.to_string(),
            )
        })
    }

    /// Serializes the interchange envelope to JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveExportEvaluationReportArchiveInterchangeError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeError::Serialization(
                error.to_string(),
            )
        })
    }

    /// Deserializes and validates an interchange envelope from JSON.
    pub fn from_json(
        input: &str,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeError> {
        let interchange: Self = serde_json::from_str(input).map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeError::Deserialization(
                error.to_string(),
            )
        })?;

        interchange.validate()?;
        Ok(interchange)
    }
}

/// Errors produced by archive interchange operations.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeError {
    /// The interchange format version is unsupported.
    #[error("unsupported archive interchange version: {0}")]
    UnsupportedVersion(u32),

    /// The archive failed validation.
    #[error("invalid archive: {0}")]
    InvalidArchive(String),

    /// JSON serialization failed.
    #[error("archive serialization failed: {0}")]
    Serialization(String),

    /// JSON deserialization failed.
    #[error("archive deserialization failed: {0}")]
    Deserialization(String),
}
