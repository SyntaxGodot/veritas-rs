use blake3::Hasher;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report::{
    AnchorPolicyAuditRetentionReport,
    RetentionReportError,
};

pub const RETENTION_REPORT_EXPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionReportExport {
    version: u32,
    exported_at_unix_ms: u64,
    report: AnchorPolicyAuditRetentionReport,
    integrity_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionReportExportError {
    #[error("export timestamp must be greater than zero")]
    InvalidTimestamp,

    #[error("export version is unsupported: {0}")]
    UnsupportedVersion(u32),

    #[error("embedded report is invalid: {0}")]
    InvalidReport(String),

    #[error("export integrity hash does not match")]
    IntegrityMismatch,

    #[error("serialization failed: {0}")]
    Serialization(String),
}

#[derive(Serialize)]
struct ExportPayload<'a> {
    version: u32,
    exported_at_unix_ms: u64,
    report: &'a AnchorPolicyAuditRetentionReport,
}

impl AnchorPolicyAuditRetentionReportExport {
    pub fn create(
        report: AnchorPolicyAuditRetentionReport,
        exported_at_unix_ms: u64,
    ) -> Result<Self, RetentionReportExportError> {
        if exported_at_unix_ms == 0 {
            return Err(RetentionReportExportError::InvalidTimestamp);
        }

        report.validate().map_err(map_report_error)?;

        let mut export = Self {
            version: RETENTION_REPORT_EXPORT_VERSION,
            exported_at_unix_ms,
            report,
            integrity_hash: String::new(),
        };

        export.integrity_hash = export.calculate_hash()?;
        export.validate()?;

        Ok(export)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn exported_at_unix_ms(&self) -> u64 {
        self.exported_at_unix_ms
    }

    pub fn report(&self) -> &AnchorPolicyAuditRetentionReport {
        &self.report
    }

    pub fn integrity_hash(&self) -> &str {
        &self.integrity_hash
    }

    pub fn to_json(&self) -> Result<String, RetentionReportExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionReportExportError::Serialization(error.to_string())
        })
    }

    pub fn from_json(
        input: &str,
    ) -> Result<Self, RetentionReportExportError> {
        let export: Self = serde_json::from_str(input).map_err(|error| {
            RetentionReportExportError::Serialization(error.to_string())
        })?;

        export.validate()?;

        Ok(export)
    }

    pub fn validate(&self) -> Result<(), RetentionReportExportError> {
        if self.version != RETENTION_REPORT_EXPORT_VERSION {
            return Err(RetentionReportExportError::UnsupportedVersion(
                self.version,
            ));
        }

        if self.exported_at_unix_ms == 0 {
            return Err(RetentionReportExportError::InvalidTimestamp);
        }

        self.report.validate().map_err(map_report_error)?;

        let expected = self.calculate_hash()?;

        if expected != self.integrity_hash {
            return Err(RetentionReportExportError::IntegrityMismatch);
        }

        Ok(())
    }

    fn calculate_hash(&self) -> Result<String, RetentionReportExportError> {
        let payload = ExportPayload {
            version: self.version,
            exported_at_unix_ms: self.exported_at_unix_ms,
            report: &self.report,
        };

        let serialized = serde_json::to_vec(&payload).map_err(|error| {
            RetentionReportExportError::Serialization(error.to_string())
        })?;

        let mut hasher = Hasher::new();
        hasher.update(b"VERITAS-RS-RETENTION-REPORT-EXPORT-V1");
        hasher.update(&serialized);

        Ok(hasher.finalize().to_hex().to_string())
    }
}

fn map_report_error(
    error: RetentionReportError,
) -> RetentionReportExportError {
    RetentionReportExportError::InvalidReport(error.to_string())
}
