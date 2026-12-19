//! Incremental collection of manifest audit metrics.

#![forbid(unsafe_code)]

use crate::manifest_audit_metrics::{
    ManifestAuditMetrics,
    ManifestAuditMetricsError,
};

/// Errors that can occur while collecting audit results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditCollectorError {
    /// A counter could not be incremented without overflowing.
    CounterOverflow,
    /// The accumulated counters could not form valid metrics.
    InvalidMetrics(ManifestAuditMetricsError),
}

/// Accumulates successful and failed manifest audit results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestAuditMetricsCollector {
    passed: usize,
    failed: usize,
}

impl ManifestAuditMetricsCollector {
    /// Creates an empty collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one successful manifest verification.
    pub fn record_pass(&mut self) -> Result<(), ManifestAuditCollectorError> {
        self.passed = self
            .passed
            .checked_add(1)
            .ok_or(ManifestAuditCollectorError::CounterOverflow)?;
        Ok(())
    }

    /// Records one failed manifest verification.
    pub fn record_failure(&mut self) -> Result<(), ManifestAuditCollectorError> {
        self.failed = self
            .failed
            .checked_add(1)
            .ok_or(ManifestAuditCollectorError::CounterOverflow)?;
        Ok(())
    }

    /// Returns the number of successful verifications.
    pub fn passed(&self) -> usize {
        self.passed
    }

    /// Returns the number of failed verifications.
    pub fn failed(&self) -> usize {
        self.failed
    }

    /// Returns the total number of recorded verifications.
    pub fn total(&self) -> Result<usize, ManifestAuditCollectorError> {
        self.passed
            .checked_add(self.failed)
            .ok_or(ManifestAuditCollectorError::CounterOverflow)
    }

    /// Produces a validated snapshot of the collected metrics.
    pub fn snapshot(
        &self,
    ) -> Result<ManifestAuditMetrics, ManifestAuditCollectorError> {
        let total = self.total()?;

        ManifestAuditMetrics::new(total, self.passed, self.failed)
            .map_err(ManifestAuditCollectorError::InvalidMetrics)
    }

    /// Clears all accumulated results.
    pub fn reset(&mut self) {
        self.passed = 0;
        self.failed = 0;
    }
}
