use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
    RetentionArchiveEvaluationReportError,
};

const EXPORT_VERSION: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportExportError {
    #[error("export timestamp cannot be zero")]
    InvalidTimestamp,

    #[error("report validation failed: {0}")]
    InvalidReport(String),

    #[error("export integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization failed: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveEvaluationReportExport {
    version: u32,
    exported_at_unix_ms: u64,
    report: RetentionArchiveEvaluationReport,
    integrity_hash: String,
}

impl RetentionArchiveEvaluationReportExport {
    pub fn create(
        report: RetentionArchiveEvaluationReport,
        exported_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveEvaluationReportExportError> {
        if exported_at_unix_ms == 0 {
            return Err(
                RetentionArchiveEvaluationReportExportError::InvalidTimestamp,
            );
        }

        report.validate().map_err(|error| {
            RetentionArchiveEvaluationReportExportError::InvalidReport(
                error.to_string(),
            )
        })?;

        let integrity_hash = Self::calculate_hash(
            EXPORT_VERSION,
            exported_at_unix_ms,
            &report,
        )?;

        let export = Self {
            version: EXPORT_VERSION,
            exported_at_unix_ms,
            report,
            integrity_hash,
        };

        export.validate()?;
        Ok(export)
    }

    fn calculate_hash(
        version: u32,
        exported_at_unix_ms: u64,
        report: &RetentionArchiveEvaluationReport,
    ) -> Result<String, RetentionArchiveEvaluationReportExportError> {
        let payload = serde_json::to_vec(&(
            version,
            exported_at_unix_ms,
            report,
        ))
        .map_err(|error| {
            RetentionArchiveEvaluationReportExportError::Serialization(
                error.to_string(),
            )
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportExportError> {
        if self.version != EXPORT_VERSION
            || self.exported_at_unix_ms == 0
            || self.integrity_hash.len() != 64
        {
            return Err(
                RetentionArchiveEvaluationReportExportError::IntegrityMismatch,
            );
        }

        self.report.validate().map_err(|error| {
            RetentionArchiveEvaluationReportExportError::InvalidReport(
                error.to_string(),
            )
        })?;

        let expected_hash = Self::calculate_hash(
            self.version,
            self.exported_at_unix_ms,
            &self.report,
        )?;

        if expected_hash != self.integrity_hash {
            return Err(
                RetentionArchiveEvaluationReportExportError::IntegrityMismatch,
            );
        }

        Ok(())
    }

    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveEvaluationReportExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveEvaluationReportExportError::Serialization(
                error.to_string(),
            )
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveEvaluationReportExportError> {
        let export: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionArchiveEvaluationReportExportError::Serialization(
                    error.to_string(),
                )
            })?;

        export.validate()?;
        Ok(export)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn exported_at_unix_ms(&self) -> u64 {
        self.exported_at_unix_ms
    }

    pub fn report(&self) -> &RetentionArchiveEvaluationReport {
        &self.report
    }

    pub fn integrity_hash(&self) -> &str {
        &self.integrity_hash
    }
}

impl From<RetentionArchiveEvaluationReportError>
    for RetentionArchiveEvaluationReportExportError
{
    fn from(error: RetentionArchiveEvaluationReportError) -> Self {
        Self::InvalidReport(error.to_string())
    }
}
