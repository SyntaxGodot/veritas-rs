//! Deterministic batch processing for manifest audit outcomes.

#![forbid(unsafe_code)]

use crate::manifest_audit_metrics::ManifestAuditMetrics;
use crate::manifest_audit_metrics_collector::{
    ManifestAuditMetricsCollector,
    ManifestAuditCollectorError,
};

/// Outcome of verifying one manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestAuditOutcome {
    /// The manifest passed verification.
    Passed,
    /// The manifest failed verification.
    Failed,
}

/// Errors returned by batch processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchError {
    /// A collector operation failed.
    Collector(ManifestAuditCollectorError),
}

/// Result of processing a batch of audit outcomes.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestAuditBatchReport {
    /// Number of outcomes processed.
    pub processed: usize,
    /// Validated aggregate metrics.
    pub metrics: ManifestAuditMetrics,
}

/// Processes a sequence of manifest audit outcomes.
#[derive(Debug, Default)]
pub struct ManifestAuditBatchProcessor;

impl ManifestAuditBatchProcessor {
    /// Processes outcomes in input order and returns aggregate metrics.
    pub fn process<I>(
        outcomes: I,
    ) -> Result<ManifestAuditBatchReport, ManifestAuditBatchError>
    where
        I: IntoIterator<Item = ManifestAuditOutcome>,
    {
        let mut collector = ManifestAuditMetricsCollector::new();

        for outcome in outcomes {
            match outcome {
                ManifestAuditOutcome::Passed => collector.record_pass(),
                ManifestAuditOutcome::Failed => collector.record_failure(),
            }
            .map_err(ManifestAuditBatchError::Collector)?;
        }

        let metrics = collector
            .snapshot()
            .map_err(ManifestAuditBatchError::Collector)?;

        Ok(ManifestAuditBatchReport {
            processed: metrics.total,
            metrics,
        })
    }
}
