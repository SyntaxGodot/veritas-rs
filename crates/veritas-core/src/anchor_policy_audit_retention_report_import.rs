use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_export::{
    AnchorPolicyAuditRetentionReportExport,
    RetentionReportExportError,
};

const IMPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionReportImport {
    version: u32,
    source_integrity_hash: String,
    imported_at_unix_ms: u64,
    report_generated_at_unix_ms: u64,
    report_record_count: usize,
    import_hash: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionReportImportError {
    #[error("invalid import timestamp")]
    InvalidTimestamp,

    #[error("source export validation failed: {0}")]
    InvalidSource(String),

    #[error("import integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization error: {0}")]
    Serialization(String),
}

impl AnchorPolicyAuditRetentionReportImport {
    pub fn import(
        export: &AnchorPolicyAuditRetentionReportExport,
        imported_at_unix_ms: u64,
    ) -> Result<Self, RetentionReportImportError> {
        if imported_at_unix_ms == 0 {
            return Err(RetentionReportImportError::InvalidTimestamp);
        }

        export
            .validate()
            .map_err(|error: RetentionReportExportError| {
                RetentionReportImportError::InvalidSource(error.to_string())
            })?;

        let source_integrity_hash = export.integrity_hash().to_owned();
        let report_generated_at_unix_ms =
            export.report().generated_at_unix_ms();
        let report_record_count = export.report().len();

        let import_hash = Self::calculate_hash(
            IMPORT_VERSION,
            &source_integrity_hash,
            imported_at_unix_ms,
            report_generated_at_unix_ms,
            report_record_count,
        )?;

        let imported = Self {
            version: IMPORT_VERSION,
            source_integrity_hash,
            imported_at_unix_ms,
            report_generated_at_unix_ms,
            report_record_count,
            import_hash,
        };

        imported.validate()?;
        Ok(imported)
    }

    fn calculate_hash(
        version: u32,
        source_integrity_hash: &str,
        imported_at_unix_ms: u64,
        report_generated_at_unix_ms: u64,
        report_record_count: usize,
    ) -> Result<String, RetentionReportImportError> {
        let payload = serde_json::to_vec(&(
            version,
            source_integrity_hash,
            imported_at_unix_ms,
            report_generated_at_unix_ms,
            report_record_count,
        ))
        .map_err(|error| {
            RetentionReportImportError::Serialization(error.to_string())
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(&self) -> Result<(), RetentionReportImportError> {
        if self.version != IMPORT_VERSION {
            return Err(RetentionReportImportError::IntegrityMismatch);
        }

        if self.imported_at_unix_ms == 0 {
            return Err(RetentionReportImportError::InvalidTimestamp);
        }

        if self.source_integrity_hash.len() != 64
            || self.import_hash.len() != 64
        {
            return Err(RetentionReportImportError::IntegrityMismatch);
        }

        let expected_hash = Self::calculate_hash(
            self.version,
            &self.source_integrity_hash,
            self.imported_at_unix_ms,
            self.report_generated_at_unix_ms,
            self.report_record_count,
        )?;

        if expected_hash != self.import_hash {
            return Err(RetentionReportImportError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(&self) -> Result<String, RetentionReportImportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionReportImportError::Serialization(error.to_string())
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionReportImportError> {
        let imported: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionReportImportError::Serialization(error.to_string())
            })?;

        imported.validate()?;
        Ok(imported)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn source_integrity_hash(&self) -> &str {
        &self.source_integrity_hash
    }

    pub fn imported_at_unix_ms(&self) -> u64 {
        self.imported_at_unix_ms
    }

    pub fn report_generated_at_unix_ms(&self) -> u64 {
        self.report_generated_at_unix_ms
    }

    pub fn report_record_count(&self) -> usize {
        self.report_record_count
    }

    pub fn import_hash(&self) -> &str {
        &self.import_hash
    }
}
