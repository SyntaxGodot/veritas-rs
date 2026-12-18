use blake3::Hasher;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_evaluator::{
    RetentionEvaluationRecord,
};

pub const RETENTION_REPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionReport {
    version: u32,
    generated_at_unix_ms: u64,
    records: Vec<RetentionEvaluationRecord>,
    integrity_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionReportError {
    #[error("report timestamp must be greater than zero")]
    InvalidTimestamp,

    #[error("retention report cannot be empty")]
    EmptyReport,

    #[error("report contains an invalid evaluation record")]
    InvalidRecord,

    #[error("report version is unsupported: {0}")]
    UnsupportedVersion(u32),

    #[error("report integrity hash does not match")]
    IntegrityMismatch,

    #[error("serialization failed: {0}")]
    Serialization(String),
}

#[derive(Serialize)]
struct ReportPayload<'a> {
    version: u32,
    generated_at_unix_ms: u64,
    records: &'a [RetentionEvaluationRecord],
}

impl AnchorPolicyAuditRetentionReport {
    pub fn create(
        records: Vec<RetentionEvaluationRecord>,
        generated_at_unix_ms: u64,
    ) -> Result<Self, RetentionReportError> {
        if generated_at_unix_ms == 0 {
            return Err(RetentionReportError::InvalidTimestamp);
        }

        if records.is_empty() {
            return Err(RetentionReportError::EmptyReport);
        }

        for record in &records {
            record
                .validate()
                .map_err(|_| RetentionReportError::InvalidRecord)?;
        }

        let mut report = Self {
            version: RETENTION_REPORT_VERSION,
            generated_at_unix_ms,
            records,
            integrity_hash: String::new(),
        };

        report.integrity_hash = report.calculate_hash()?;
        report.validate()?;

        Ok(report)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn generated_at_unix_ms(&self) -> u64 {
        self.generated_at_unix_ms
    }

    pub fn records(&self) -> &[RetentionEvaluationRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn integrity_hash(&self) -> &str {
        &self.integrity_hash
    }

    pub fn to_json(&self) -> Result<String, RetentionReportError> {
        self.validate()?;

        serde_json::to_string_pretty(self)
            .map_err(|error| {
                RetentionReportError::Serialization(error.to_string())
            })
    }

    pub fn from_json(input: &str) -> Result<Self, RetentionReportError> {
        let report: Self = serde_json::from_str(input)
            .map_err(|error| {
                RetentionReportError::Serialization(error.to_string())
            })?;

        report.validate()?;

        Ok(report)
    }

    pub fn validate(&self) -> Result<(), RetentionReportError> {
        if self.version != RETENTION_REPORT_VERSION {
            return Err(RetentionReportError::UnsupportedVersion(
                self.version,
            ));
        }

        if self.generated_at_unix_ms == 0 {
            return Err(RetentionReportError::InvalidTimestamp);
        }

        if self.records.is_empty() {
            return Err(RetentionReportError::EmptyReport);
        }

        for record in &self.records {
            record
                .validate()
                .map_err(|_| RetentionReportError::InvalidRecord)?;
        }

        let expected = self.calculate_hash()?;

        if expected != self.integrity_hash {
            return Err(RetentionReportError::IntegrityMismatch);
        }

        Ok(())
    }

    fn calculate_hash(&self) -> Result<String, RetentionReportError> {
        let payload = ReportPayload {
            version: self.version,
            generated_at_unix_ms: self.generated_at_unix_ms,
            records: &self.records,
        };

        let serialized = serde_json::to_vec(&payload)
            .map_err(|error| {
                RetentionReportError::Serialization(error.to_string())
            })?;

        let mut hasher = Hasher::new();
        hasher.update(b"VERITAS-RS-RETENTION-REPORT-V1");
        hasher.update(&serialized);

        Ok(hasher.finalize().to_hex().to_string())
    }
}
