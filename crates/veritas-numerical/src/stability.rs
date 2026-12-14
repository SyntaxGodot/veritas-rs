
use serde::{Deserialize, Serialize};
use veritas_core::{VeritasError, VeritasResult};

/// Configuration for numerical stability verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericalCheckConfig {
    /// Maximum acceptable absolute error.
    pub max_absolute_error: f64,

    /// Maximum acceptable relative error.
    pub max_relative_error: f64,

    /// Numerical epsilon used to stabilize relative error calculations.
    pub epsilon: f64,

    /// Whether every computed value must be finite.
    pub require_finite_values: bool,
}

impl Default for NumericalCheckConfig {
    fn default() -> Self {
        Self {
            max_absolute_error: 1e-8,
            max_relative_error: 1e-6,
            epsilon: 1e-12,
            require_finite_values: true,
        }
    }
}

impl NumericalCheckConfig {
    /// Validates the numerical configuration.
    pub fn validate(&self) -> VeritasResult<()> {
        if !self.max_absolute_error.is_finite()
            || self.max_absolute_error < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "max_absolute_error must be finite and non-negative".into(),
            ));
        }

        if !self.max_relative_error.is_finite()
            || self.max_relative_error < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "max_relative_error must be finite and non-negative".into(),
            ));
        }

        if !self.epsilon.is_finite() || self.epsilon <= 0.0 {
            return Err(VeritasError::InvalidConfiguration(
                "epsilon must be finite and positive".into(),
            ));
        }

        Ok(())
    }
}

/// Numerical reliability issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum NumericalIssue {
    /// Computed values contain NaN or infinity.
    NonFiniteValues {
        /// Number of non-finite computed values.
        count: usize,
    },

    /// Reference values contain NaN or infinity.
    NonFiniteReferenceValues {
        /// Number of non-finite reference values.
        count: usize,
    },

    /// Absolute error exceeds the configured limit.
    ExcessiveAbsoluteError {
        /// Observed maximum absolute error.
        observed: f64,
        /// Configured maximum absolute error.
        maximum: f64,
    },

    /// Relative error exceeds the configured limit.
    ExcessiveRelativeError {
        /// Observed relative error.
        observed: f64,
        /// Configured maximum relative error.
        maximum: f64,
    },

    /// A finite reference value became zero in the computation.
    PossibleUnderflow {
        /// Number of detected cases.
        count: usize,
    },

    /// A finite reference value produced a non-finite result.
    PossibleOverflow {
        /// Number of detected cases.
        count: usize,
    },

    /// Numerical error computation overflowed.
    ErrorCalculationOverflow,
}

/// Numerical statistics for a comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericalStatistics {
    /// Total number of compared values.
    pub total_values: usize,

    /// Number of pairs where both values are finite.
    pub finite_pairs: usize,

    /// Number of non-finite computed values.
    pub non_finite_values: usize,

    /// Number of non-finite reference values.
    pub non_finite_reference_values: usize,

    /// Maximum absolute error across finite pairs.
    pub max_absolute_error: f64,

    /// Mean absolute error across finite pairs.
    pub mean_absolute_error: f64,

    /// Relative L2 error across finite pairs.
    pub relative_l2_error: f64,

    /// Number of possible underflow cases.
    pub possible_underflow_count: usize,

    /// Number of possible overflow cases.
    pub possible_overflow_count: usize,
}

/// Result of numerical stability verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericalCheckResult {
    /// Whether all configured checks passed.
    pub passed: bool,

    /// Computed numerical statistics.
    pub statistics: NumericalStatistics,

    /// Detected numerical issues.
    pub issues: Vec<NumericalIssue>,
}

/// Computes the Euclidean norm using scaled sum-of-squares.
///
/// This reduces intermediate overflow and underflow.
fn stable_l2_norm(values: &[f64]) -> f64 {
    let mut scale = 0.0_f64;
    let mut sum_squares = 1.0_f64;

    for value in values {
        let absolute = value.abs();

        if absolute == 0.0 {
            continue;
        }

        if scale < absolute {
            let ratio = scale / absolute;
            sum_squares = 1.0 + sum_squares * ratio * ratio;
            scale = absolute;
        } else {
            let ratio = absolute / scale;
            sum_squares += ratio * ratio;
        }
    }

    if scale == 0.0 {
        0.0
    } else {
        scale * sum_squares.sqrt()
    }
}

/// Checks numerical stability by comparing computed and reference values.
///
/// Non-finite pairs are excluded from numerical error calculations.
/// They are still reported independently as issues.
///
/// Relative L2 error is calculated as:
///
/// `||computed - reference||₂ / (||reference||₂ + epsilon)`
///
/// # Errors
///
/// Returns an error when the input arrays are empty, have different
/// lengths, or the configuration is invalid.
pub fn check_numerical_stability(
    computed: &[f64],
    reference: &[f64],
    config: &NumericalCheckConfig,
) -> VeritasResult<NumericalCheckResult> {
    config.validate()?;

    if computed.is_empty() {
        return Err(VeritasError::InvalidInput(
            "computed values must not be empty".into(),
        ));
    }

    if computed.len() != reference.len() {
        return Err(VeritasError::InvalidInput(
            "computed and reference arrays must have equal lengths".into(),
        ));
    }

    let total_values = computed.len();

    let non_finite_values = computed
        .iter()
        .filter(|value| !value.is_finite())
        .count();

    let non_finite_reference_values = reference
        .iter()
        .filter(|value| !value.is_finite())
        .count();

    let mut absolute_errors = Vec::new();
    let mut differences = Vec::new();
    let mut reference_values = Vec::new();

    let mut possible_underflow_count = 0;
    let mut possible_overflow_count = 0;

    for (&actual, &expected) in computed.iter().zip(reference.iter()) {
        if expected.is_finite() && !actual.is_finite() {
            possible_overflow_count += 1;
        }

        if expected.is_finite()
            && expected != 0.0
            && actual == 0.0
        {
            possible_underflow_count += 1;
        }

        if actual.is_finite() && expected.is_finite() {
            let difference = actual - expected;

            if !difference.is_finite() {
                // The values are individually finite, but their
                // difference cannot be represented as a finite f64.
                absolute_errors.push(f64::INFINITY);
                differences.push(difference);
                reference_values.push(expected);
            } else {
                absolute_errors.push(difference.abs());
                differences.push(difference);
                reference_values.push(expected);
            }
        }
    }

    let finite_pairs = absolute_errors.len();

    let max_absolute_error = absolute_errors
        .iter()
        .copied()
        .fold(0.0_f64, f64::max);

    let mean_absolute_error = if finite_pairs == 0 {
        0.0
    } else {
        let mut mean = 0.0_f64;

        for (index, error) in absolute_errors.iter().enumerate() {
            mean += (*error - mean) / (index + 1) as f64;
        }

        mean
    };

    let numerator = stable_l2_norm(&differences);
    let denominator = stable_l2_norm(&reference_values);

    let relative_l2_error =
        numerator / (denominator + config.epsilon);

    let statistics = NumericalStatistics {
        total_values,
        finite_pairs,
        non_finite_values,
        non_finite_reference_values,
        max_absolute_error,
        mean_absolute_error,
        relative_l2_error,
        possible_underflow_count,
        possible_overflow_count,
    };

    let mut issues = Vec::new();

    if config.require_finite_values && non_finite_values > 0 {
        issues.push(NumericalIssue::NonFiniteValues {
            count: non_finite_values,
        });
    }

    if non_finite_reference_values > 0 {
        issues.push(NumericalIssue::NonFiniteReferenceValues {
            count: non_finite_reference_values,
        });
    }

    if max_absolute_error > config.max_absolute_error {
        issues.push(NumericalIssue::ExcessiveAbsoluteError {
            observed: max_absolute_error,
            maximum: config.max_absolute_error,
        });
    }

    if relative_l2_error.is_infinite() {
        issues.push(NumericalIssue::ErrorCalculationOverflow);
    } else if relative_l2_error > config.max_relative_error {
        issues.push(NumericalIssue::ExcessiveRelativeError {
            observed: relative_l2_error,
            maximum: config.max_relative_error,
        });
    }

    if possible_underflow_count > 0 {
        issues.push(NumericalIssue::PossibleUnderflow {
            count: possible_underflow_count,
        });
    }

    if possible_overflow_count > 0 {
        issues.push(NumericalIssue::PossibleOverflow {
            count: possible_overflow_count,
        });
    }

    let passed = issues.is_empty();

    Ok(NumericalCheckResult {
        passed,
        statistics,
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_identical_values() {
        let values = [1.0, 2.0, 3.0];

        let result = check_numerical_stability(
            &values,
            &values,
            &NumericalCheckConfig::default(),
        )
        .unwrap();

        assert!(result.passed);
        assert_eq!(result.statistics.max_absolute_error, 0.0);
    }

    #[test]
    fn detects_absolute_error() {
        let computed = [1.0, 2.5];
        let reference = [1.0, 2.0];

        let config = NumericalCheckConfig {
            max_absolute_error: 0.1,
            ..Default::default()
        };

        let result =
            check_numerical_stability(&computed, &reference, &config)
                .unwrap();

        assert!(!result.passed);
    }

    #[test]
    fn detects_non_finite_values() {
        let computed = [1.0, f64::NAN];
        let reference = [1.0, 2.0];

        let result = check_numerical_stability(
            &computed,
            &reference,
            &NumericalCheckConfig::default(),
        )
        .unwrap();

        assert!(!result.passed);
        assert_eq!(result.statistics.non_finite_values, 1);
    }

    #[test]
    fn detects_possible_underflow() {
        let computed = [0.0];
        let reference = [1e-200];

        let result = check_numerical_stability(
            &computed,
            &reference,
            &NumericalCheckConfig::default(),
        )
        .unwrap();

        assert!(result.issues.iter().any(|issue| {
            matches!(issue, NumericalIssue::PossibleUnderflow { .. })
        }));
    }

    #[test]
    fn detects_possible_overflow() {
        let computed = [f64::INFINITY];
        let reference = [1e200];

        let result = check_numerical_stability(
            &computed,
            &reference,
            &NumericalCheckConfig::default(),
        )
        .unwrap();

        assert!(result.issues.iter().any(|issue| {
            matches!(issue, NumericalIssue::PossibleOverflow { .. })
        }));
    }

    #[test]
    fn rejects_different_lengths() {
        let result = check_numerical_stability(
            &[1.0, 2.0],
            &[1.0],
            &NumericalCheckConfig::default(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_empty_inputs() {
        let result = check_numerical_stability(
            &[],
            &[],
            &NumericalCheckConfig::default(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_configuration() {
        let config = NumericalCheckConfig {
            epsilon: 0.0,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }
}
