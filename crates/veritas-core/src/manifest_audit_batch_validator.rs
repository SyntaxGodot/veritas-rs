//! Validation rules for manifest audit batch reports.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;

/// Reasons why a batch report is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchValidationError {
    /// The processed count differs from the metrics total.
    ProcessedCountMismatch {
        processed: usize,
        total: usize,
    },
    /// The metrics counters do not add up to the total.
    InconsistentCounters {
        total: usize,
        passed: usize,
        failed: usize,
    },
    /// The success ratio does not match the counters.
    SuccessRatioMismatch,
}

/// Validates manifest audit batch reports.
#[derive(Debug, Default)]
pub struct ManifestAuditBatchValidator;

impl ManifestAuditBatchValidator {
    /// Validates the internal consistency of a batch report.
    pub fn validate(
        report: &ManifestAuditBatchReport,
    ) -> Result<(), ManifestAuditBatchValidationError> {
        let metrics = &report.metrics;

        if report.processed != metrics.total {
            return Err(
                ManifestAuditBatchValidationError::ProcessedCountMismatch {
                    processed: report.processed,
                    total: metrics.total,
                },
            );
        }

        if metrics.passed.checked_add(metrics.failed) != Some(metrics.total) {
            return Err(
                ManifestAuditBatchValidationError::InconsistentCounters {
                    total: metrics.total,
                    passed: metrics.passed,
                    failed: metrics.failed,
                },
            );
        }

        let expected_ratio = if metrics.total == 0 {
            None
        } else {
            Some(metrics.passed as f64 / metrics.total as f64)
        };

        if metrics.success_ratio != expected_ratio {
            return Err(
                ManifestAuditBatchValidationError::SuccessRatioMismatch,
            );
        }

        Ok(())
    }
}
