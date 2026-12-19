//! Versioned JSON interchange for manifest audit batch reports.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;

/// Current serialization format version.
pub const MANIFEST_AUDIT_BATCH_FORMAT_VERSION: u32 = 1;

/// Serialized representation of a batch report.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ManifestAuditBatchDocument {
    /// Format version.
    pub format_version: u32,
    /// Number of processed outcomes.
    pub processed: usize,
    /// Number of successful outcomes.
    pub passed: usize,
    /// Number of failed outcomes.
    pub failed: usize,
    /// Success ratio, absent for an empty batch.
    pub success_ratio: Option<f64>,
}

/// Errors encountered during batch serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchSerializationError {
    /// JSON encoding or decoding failed.
    Json(String),
    /// The document uses an unsupported format version.
    UnsupportedVersion(u32),
    /// The document contains inconsistent counters or metrics.
    InvalidMetrics,
}

impl ManifestAuditBatchDocument {
    /// Builds a document from a batch report.
    pub fn from_report(report: &ManifestAuditBatchReport) -> Self {
        Self {
            format_version: MANIFEST_AUDIT_BATCH_FORMAT_VERSION,
            processed: report.processed,
            passed: report.metrics.passed,
            failed: report.metrics.failed,
            success_ratio: report.metrics.success_ratio,
        }
    }

    /// Converts this document back into a validated batch report.
    pub fn into_report(
        self,
    ) -> Result<ManifestAuditBatchReport, ManifestAuditBatchSerializationError> {
        if self.format_version != MANIFEST_AUDIT_BATCH_FORMAT_VERSION {
            return Err(
                ManifestAuditBatchSerializationError::UnsupportedVersion(
                    self.format_version,
                ),
            );
        }

        if self.passed.checked_add(self.failed) != Some(self.processed) {
            return Err(ManifestAuditBatchSerializationError::InvalidMetrics);
        }

        let expected_ratio = if self.processed == 0 {
            None
        } else {
            Some(self.passed as f64 / self.processed as f64)
        };

        if self.success_ratio != expected_ratio {
            return Err(ManifestAuditBatchSerializationError::InvalidMetrics);
        }

        let metrics = crate::manifest_audit_metrics::ManifestAuditMetrics::new(
            self.processed,
            self.passed,
            self.failed,
        )
        .map_err(|_| ManifestAuditBatchSerializationError::InvalidMetrics)?;

        Ok(ManifestAuditBatchReport {
            processed: self.processed,
            metrics,
        })
    }

    /// Encodes the document as JSON.
    pub fn to_json(
        &self,
    ) -> Result<String, ManifestAuditBatchSerializationError> {
        serde_json::to_string_pretty(self)
            .map_err(|error| ManifestAuditBatchSerializationError::Json(error.to_string()))
    }

    /// Decodes a document from JSON.
    pub fn from_json(
        input: &str,
    ) -> Result<Self, ManifestAuditBatchSerializationError> {
        serde_json::from_str(input)
            .map_err(|error| ManifestAuditBatchSerializationError::Json(error.to_string()))
    }
}
