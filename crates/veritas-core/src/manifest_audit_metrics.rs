//! Compact, validated metrics for manifest audit operations.

#![forbid(unsafe_code)]

/// Metrics derived from an audit operation.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestAuditMetrics {
    /// Number of manifests examined.
    pub total: usize,
    /// Number of successfully verified manifests.
    pub passed: usize,
    /// Number of manifests that failed verification.
    pub failed: usize,
    /// Fraction of manifests that passed, or `None` for an empty audit.
    pub success_ratio: Option<f64>,
}

/// Errors produced when audit metrics are inconsistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditMetricsError {
    /// The passed and failed counts do not add up to the total.
    InconsistentCounts {
        total: usize,
        passed: usize,
        failed: usize,
    },
}

impl ManifestAuditMetrics {
    /// Creates metrics after validating the supplied counters.
    pub fn new(
        total: usize,
        passed: usize,
        failed: usize,
    ) -> Result<Self, ManifestAuditMetricsError> {
        if passed.checked_add(failed) != Some(total) {
            return Err(ManifestAuditMetricsError::InconsistentCounts {
                total,
                passed,
                failed,
            });
        }

        let success_ratio = if total == 0 {
            None
        } else {
            Some(passed as f64 / total as f64)
        };

        Ok(Self {
            total,
            passed,
            failed,
            success_ratio,
        })
    }

    /// Returns `true` when every examined manifest passed.
    pub fn is_fully_successful(&self) -> bool {
        self.total > 0 && self.failed == 0 && self.passed == self.total
    }

    /// Returns `true` when at least one manifest failed.
    pub fn has_failures(&self) -> bool {
        self.failed > 0
    }

    /// Returns `true` when no manifests were examined.
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Returns the failure fraction, or `None` for an empty audit.
    pub fn failure_ratio(&self) -> Option<f64> {
        if self.total == 0 {
            None
        } else {
            Some(self.failed as f64 / self.total as f64)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_success_ratio() {
        let metrics = ManifestAuditMetrics::new(10, 8, 2).unwrap();
        assert_eq!(metrics.success_ratio, Some(0.8));
        assert_eq!(metrics.failure_ratio(), Some(0.2));
    }

    #[test]
    fn accepts_empty_audit() {
        let metrics = ManifestAuditMetrics::new(0, 0, 0).unwrap();
        assert!(metrics.is_empty());
        assert_eq!(metrics.success_ratio, None);
        assert_eq!(metrics.failure_ratio(), None);
    }

    #[test]
    fn rejects_inconsistent_counts() {
        let result = ManifestAuditMetrics::new(5, 3, 1);
        assert!(matches!(
            result,
            Err(ManifestAuditMetricsError::InconsistentCounts { .. })
        ));
    }

    #[test]
    fn identifies_full_success() {
        let metrics = ManifestAuditMetrics::new(4, 4, 0).unwrap();
        assert!(metrics.is_fully_successful());
        assert!(!metrics.has_failures());
    }

    #[test]
    fn identifies_failures() {
        let metrics = ManifestAuditMetrics::new(4, 3, 1).unwrap();
        assert!(metrics.has_failures());
        assert!(!metrics.is_fully_successful());
    }
}
