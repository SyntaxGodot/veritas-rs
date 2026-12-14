
use serde::{Deserialize, Serialize};

use crate::{VeritasError, VeritasResult};

/// Resource limits applied to a verification execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum execution duration in milliseconds.
    pub max_execution_time_ms: u64,

    /// Maximum memory consumption in bytes.
    pub max_memory_bytes: Option<u64>,

    /// Maximum CPU time in milliseconds.
    pub max_cpu_time_ms: Option<u64>,

    /// Maximum number of worker threads.
    pub max_worker_threads: usize,

    /// Maximum number of processed records.
    pub max_records: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_execution_time_ms: 30_000,
            max_memory_bytes: None,
            max_cpu_time_ms: None,
            max_worker_threads: 4,
            max_records: None,
        }
    }
}

impl ResourceLimits {
    /// Validates resource limits.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.max_execution_time_ms == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "Maximum execution time must be greater than zero."
                    .to_owned(),
            ));
        }

        if self.max_worker_threads == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "At least one worker thread must be allowed.".to_owned(),
            ));
        }

        if self.max_memory_bytes == Some(0) {
            return Err(VeritasError::InvalidConfiguration(
                "Memory limit must be greater than zero.".to_owned(),
            ));
        }

        if self.max_cpu_time_ms == Some(0) {
            return Err(VeritasError::InvalidConfiguration(
                "CPU time limit must be greater than zero.".to_owned(),
            ));
        }

        if self.max_records == Some(0) {
            return Err(VeritasError::InvalidConfiguration(
                "Record limit must be greater than zero.".to_owned(),
            ));
        }

        Ok(())
    }
}

/// Observed resource consumption during an execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// Elapsed wall-clock time in milliseconds.
    pub elapsed_time_ms: u64,

    /// CPU time consumed in milliseconds, if available.
    pub cpu_time_ms: Option<u64>,

    /// Peak memory consumption in bytes, if available.
    pub peak_memory_bytes: Option<u64>,

    /// Number of worker threads used.
    pub worker_threads: usize,

    /// Number of records processed.
    pub records_processed: u64,
}

impl ResourceUsage {
    /// Creates a resource usage measurement.
    pub fn validate(&self) -> VeritasResult<()> {
    Ok(())
}
    }

    /// Validates resource usage measurements.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.cpu_time_ms.is_some_and(|value| value > u64::MAX) {
            return Err(VeritasError::InvalidInput(
                "CPU time measurement is invalid.".to_owned(),
            ));
        }

        Ok(())
    }

    /// Checks the measurements against configured limits.
    ///
    /// Returns all detected violations instead of stopping at
    /// the first violation.
    pub fn check_limits(
        &self,
        limits: &ResourceLimits,
    ) -> VeritasResult<Vec<ResourceViolation>> {
        limits.validate()?;
        self.validate()?;

        let mut violations = Vec::new();

        if self.elapsed_time_ms > limits.max_execution_time_ms {
            violations.push(ResourceViolation::ExecutionTimeExceeded {
                observed_ms: self.elapsed_time_ms,
                limit_ms: limits.max_execution_time_ms,
            });
        }

        if let (Some(observed), Some(limit)) =
            (self.peak_memory_bytes, limits.max_memory_bytes)
        {
            if observed > limit {
                violations.push(ResourceViolation::MemoryExceeded {
                    observed_bytes: observed,
                    limit_bytes: limit,
                });
            }
        }

        if let (Some(observed), Some(limit)) =
            (self.cpu_time_ms, limits.max_cpu_time_ms)
        {
            if observed > limit {
                violations.push(ResourceViolation::CpuTimeExceeded {
                    observed_ms: observed,
                    limit_ms: limit,
                });
            }
        }

        if self.worker_threads > limits.max_worker_threads {
            violations.push(ResourceViolation::WorkerThreadsExceeded {
                observed: self.worker_threads,
                limit: limits.max_worker_threads,
            });
        }

        if let Some(limit) = limits.max_records {
            if self.records_processed > limit {
                violations.push(ResourceViolation::RecordsExceeded {
                    observed: self.records_processed,
                    limit,
                });
            }
        }

        Ok(violations)
    }

    /// Returns true when no resource limit is exceeded.
    pub fn is_within_limits(
        &self,
        limits: &ResourceLimits,
    ) -> VeritasResult<bool> {
        Ok(self.check_limits(limits)?.is_empty())
    }
}

/// A detected resource limit violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResourceViolation {
    /// Wall-clock execution time exceeded its limit.
    ExecutionTimeExceeded {
        /// Observed elapsed time.
        observed_ms: u64,
        /// Configured maximum elapsed time.
        limit_ms: u64,
    },

    /// Peak memory exceeded its limit.
    MemoryExceeded {
        /// Observed peak memory.
        observed_bytes: u64,
        /// Configured maximum memory.
        limit_bytes: u64,
    },

    /// CPU time exceeded its limit.
    CpuTimeExceeded {
        /// Observed CPU time.
        observed_ms: u64,
        /// Configured maximum CPU time.
        limit_ms: u64,
    },

    /// Worker thread count exceeded its limit.
    WorkerThreadsExceeded {
        /// Observed worker count.
        observed: usize,
        /// Configured maximum worker count.
        limit: usize,
    },

    /// Processed record count exceeded its limit.
    RecordsExceeded {
        /// Observed number of records.
        observed: u64,
        /// Configured maximum record count.
        limit: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_valid() {
        assert!(ResourceLimits::default().validate().is_ok());
    }

    #[test]
    fn rejects_zero_execution_time() {
        let limits = ResourceLimits {
            max_execution_time_ms: 0,
            ..ResourceLimits::default()
        };

        assert!(limits.validate().is_err());
    }

    #[test]
    fn rejects_zero_worker_threads() {
        let limits = ResourceLimits {
            max_worker_threads: 0,
            ..ResourceLimits::default()
        };

        assert!(limits.validate().is_err());
    }

    #[test]
    fn accepts_usage_within_limits() {
        let limits = ResourceLimits::default();

        let usage = ResourceUsage {
            elapsed_time_ms: 1000,
            worker_threads: 2,
            records_processed: 500,
            ..ResourceUsage::default()
        };

        assert!(usage.is_within_limits(&limits).unwrap());
    }

    #[test]
    fn detects_execution_time_violation() {
        let limits = ResourceLimits {
            max_execution_time_ms: 100,
            ..ResourceLimits::default()
        };

        let usage = ResourceUsage::new(150);

        let violations = usage.check_limits(&limits).unwrap();

        assert_eq!(
            violations,
            vec![ResourceViolation::ExecutionTimeExceeded {
                observed_ms: 150,
                limit_ms: 100,
            }]
        );
    }

    #[test]
    fn detects_memory_violation() {
        let limits = ResourceLimits {
            max_memory_bytes: Some(1024),
            ..ResourceLimits::default()
        };

        let usage = ResourceUsage {
            peak_memory_bytes: Some(2048),
            ..ResourceUsage::default()
        };

        let violations = usage.check_limits(&limits).unwrap();

        assert!(matches!(
            violations.as_slice(),
            [ResourceViolation::MemoryExceeded { .. }]
        ));
    }

    #[test]
    fn detects_multiple_violations() {
        let limits = ResourceLimits {
            max_execution_time_ms: 100,
            max_memory_bytes: Some(1024),
            max_cpu_time_ms: Some(50),
            max_worker_threads: 2,
            max_records: Some(100),
        };

        let usage = ResourceUsage {
            elapsed_time_ms: 200,
            cpu_time_ms: Some(100),
            peak_memory_bytes: Some(2048),
            worker_threads: 4,
            records_processed: 200,
        };

        let violations = usage.check_limits(&limits).unwrap();

        assert_eq!(violations.len(), 5);
    }

    #[test]
    fn missing_optional_measurements_do_not_create_violations() {
        let limits = ResourceLimits {
            max_memory_bytes: Some(1024),
            max_cpu_time_ms: Some(100),
            ..ResourceLimits::default()
        };

        let usage = ResourceUsage::default();

        assert!(usage.check_limits(&limits).unwrap().is_empty());
    }

    #[test]
    fn serializes_resource_usage() {
        let usage = ResourceUsage {
            elapsed_time_ms: 100,
            cpu_time_ms: Some(80),
            peak_memory_bytes: Some(4096),
            worker_threads: 2,
            records_processed: 50,
        };

        let json = serde_json::to_string(&usage).unwrap();
        let restored: ResourceUsage =
            serde_json::from_str(&json).unwrap();

        assert_eq!(usage, restored);
    }
}
