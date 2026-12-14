
use serde::{Deserialize, Serialize};

use crate::{VeritasError, VeritasResult};

/// Classification assigned to a numerical metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThresholdLevel {
    /// Metric satisfies the configured acceptance threshold.
    Pass,

    /// Metric is acceptable but requires attention.
    Warning,

    /// Metric exceeds the configured failure threshold.
    Failure,
}

/// Configurable thresholds for numerical reliability metrics.
///
/// Thresholds are upper bounds: smaller metric values are better.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MetricThreshold {
    /// Maximum value accepted without a warning.
    pub pass_max: f64,

    /// Maximum value accepted before classification as a failure.
    pub warning_max: f64,
}

impl MetricThreshold {
    /// Creates and validates a numerical threshold.
    ///
    /// # Errors
    ///
    /// Returns an error if either value is non-finite, negative,
    /// or if the warning threshold is smaller than the pass threshold.
    pub fn new(pass_max: f64, warning_max: f64) -> VeritasResult<Self> {
        let threshold = Self {
            pass_max,
            warning_max,
        };

        threshold.validate()?;

        Ok(threshold)
    }

    /// Validates threshold configuration.
    pub fn validate(&self) -> VeritasResult<()> {
        if !self.pass_max.is_finite()
            || !self.warning_max.is_finite()
            || self.pass_max < 0.0
            || self.warning_max < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "Thresholds must be finite and non-negative.".to_owned(),
            ));
        }

        if self.warning_max < self.pass_max {
            return Err(VeritasError::InvalidConfiguration(
                "Warning threshold cannot be smaller than pass threshold."
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Classifies a metric against the configured thresholds.
    ///
    /// Boundary behavior:
    /// - `metric <= pass_max`: Pass.
    /// - `pass_max < metric <= warning_max`: Warning.
    /// - `metric > warning_max`: Failure.
    ///
    /// # Errors
    ///
    /// Returns an error if the metric is non-finite or negative,
    /// or if the threshold configuration is invalid.
    pub fn classify(&self, metric: f64) -> VeritasResult<ThresholdLevel> {
        self.validate()?;

        if !metric.is_finite() || metric < 0.0 {
            return Err(VeritasError::InvalidInput(
                "Metric must be finite and non-negative.".to_owned(),
            ));
        }

        if metric <= self.pass_max {
            Ok(ThresholdLevel::Pass)
        } else if metric <= self.warning_max {
            Ok(ThresholdLevel::Warning)
        } else {
            Ok(ThresholdLevel::Failure)
        }
    }
}

/// Default thresholds for numerical relative error.
///
/// These values are initial engineering defaults, not universal
/// scientific acceptance criteria.
pub fn default_relative_error_threshold() -> MetricThreshold {
    MetricThreshold {
        pass_max: 1e-6,
        warning_max: 1e-3,
    }
}

/// Default thresholds for coefficient of variation.
///
/// These values must be calibrated for the evaluated workload.
pub fn default_variability_threshold() -> MetricThreshold {
    MetricThreshold {
        pass_max: 0.01,
        warning_max: 0.05,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_threshold_can_be_created() {
        let threshold = MetricThreshold::new(0.01, 0.05);

        assert!(threshold.is_ok());
    }

    #[test]
    fn invalid_threshold_order_is_rejected() {
        assert!(MetricThreshold::new(0.05, 0.01).is_err());
    }

    #[test]
    fn negative_threshold_is_rejected() {
        assert!(MetricThreshold::new(-0.01, 0.05).is_err());
    }

    #[test]
    fn pass_boundary_is_inclusive() {
        let threshold = MetricThreshold::new(0.01, 0.05).unwrap();

        assert_eq!(
            threshold.classify(0.01).unwrap(),
            ThresholdLevel::Pass
        );
    }

    #[test]
    fn warning_boundary_is_inclusive() {
        let threshold = MetricThreshold::new(0.01, 0.05).unwrap();

        assert_eq!(
            threshold.classify(0.05).unwrap(),
            ThresholdLevel::Warning
        );
    }

    #[test]
    fn values_above_warning_threshold_fail() {
        let threshold = MetricThreshold::new(0.01, 0.05).unwrap();

        assert_eq!(
            threshold.classify(0.06).unwrap(),
            ThresholdLevel::Failure
        );
    }

    #[test]
    fn non_finite_metrics_are_rejected() {
        let threshold = MetricThreshold::new(0.01, 0.05).unwrap();

        assert!(threshold.classify(f64::NAN).is_err());
        assert!(threshold.classify(f64::INFINITY).is_err());
    }

    #[test]
    fn default_relative_error_threshold_is_valid() {
        assert!(default_relative_error_threshold().validate().is_ok());
    }

    #[test]
    fn default_variability_threshold_is_valid() {
        assert!(default_variability_threshold().validate().is_ok());
    }
}
