
use serde::{Deserialize, Serialize};
use veritas_core::{VeritasError, VeritasResult};

/// Expected mathematical relationship between two model outputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MetamorphicRelation {
    /// Both outputs should be equal within the configured tolerance.
    Invariant,

    /// The transformed output should equal:
    ///
    /// `scale * original + offset`
    Equivariant {
        /// Expected output scaling factor.
        scale: f64,

        /// Expected output offset.
        offset: f64,
    },

    /// Outputs should be approximately equal.
    ApproximateEquality,

    /// The transformed output should be greater than or equal
    /// to the original output.
    MonotonicIncreasing,

    /// The transformed output should be less than or equal
    /// to the original output.
    MonotonicDecreasing,
}

/// Configuration for metamorphic verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetamorphicCheckConfig {
    /// Maximum allowed absolute difference.
    pub absolute_tolerance: f64,

    /// Maximum allowed relative difference.
    pub relative_tolerance: f64,

    /// Small positive value used to stabilize relative comparisons.
    pub epsilon: f64,
}

impl Default for MetamorphicCheckConfig {
    fn default() -> Self {
        Self {
            absolute_tolerance: 1e-8,
            relative_tolerance: 1e-6,
            epsilon: 1e-12,
        }
    }
}

impl MetamorphicCheckConfig {
    /// Validates the configuration.
    pub fn validate(&self) -> VeritasResult<()> {
        if !self.absolute_tolerance.is_finite()
            || self.absolute_tolerance < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "absolute_tolerance must be finite and non-negative".into(),
            ));
        }

        if !self.relative_tolerance.is_finite()
            || self.relative_tolerance < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "relative_tolerance must be finite and non-negative".into(),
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

/// A detected metamorphic testing issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MetamorphicIssue {
    /// The output vectors have different lengths.
    OutputLengthMismatch {
        /// Original output length.
        original: usize,

        /// Transformed output length.
        transformed: usize,
    },

    /// One or more outputs contain NaN or infinity.
    NonFiniteOutputs {
        /// Number of non-finite values.
        count: usize,
    },

    /// The observed relationship exceeds the configured tolerance.
    RelationViolation {
        /// Maximum observed absolute difference.
        max_absolute_difference: f64,

        /// Maximum observed relative difference.
        max_relative_difference: f64,
    },

    /// The monotonic relationship was violated.
    MonotonicityViolation {
        /// Number of violating output pairs.
        count: usize,
    },

    /// The expected transformation produced a non-finite value.
    InvalidExpectedOutput {
        /// Number of invalid expected values.
        count: usize,
    },
}

/// Result of a metamorphic verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetamorphicCheckResult {
    /// Whether the metamorphic relationship passed.
    pub passed: bool,

    /// Number of output values compared.
    pub compared_values: usize,

    /// Maximum absolute difference.
    pub max_absolute_difference: f64,

    /// Maximum relative difference.
    pub max_relative_difference: f64,

    /// Mean absolute difference.
    pub mean_absolute_difference: f64,

    /// Detected issues.
    pub issues: Vec<MetamorphicIssue>,
}

/// Returns true if two values are approximately equal.
fn approximately_equal(
    actual: f64,
    expected: f64,
    config: &MetamorphicCheckConfig,
) -> bool {
    let absolute_difference = (actual - expected).abs();

    if !absolute_difference.is_finite() {
        return false;
    }

    let scale = actual.abs().max(expected.abs());

    let relative_difference =
        absolute_difference / (scale + config.epsilon);

    absolute_difference <= config.absolute_tolerance
        || relative_difference <= config.relative_tolerance
}

/// Verifies a mathematical relationship between two model outputs.
///
/// The original and transformed outputs must have equal lengths.
///
/// # Errors
///
/// Returns an error if the configuration is invalid or either
/// output vector is empty.
pub fn check_metamorphic_relation(
    original: &[f64],
    transformed: &[f64],
    relation: &MetamorphicRelation,
    config: &MetamorphicCheckConfig,
) -> VeritasResult<MetamorphicCheckResult> {
    config.validate()?;

    if original.is_empty() || transformed.is_empty() {
        return Err(VeritasError::InvalidInput(
            "metamorphic outputs must not be empty".into(),
        ));
    }

    if original.len() != transformed.len() {
        return Ok(MetamorphicCheckResult {
            passed: false,
            compared_values: 0,
            max_absolute_difference: 0.0,
            max_relative_difference: 0.0,
            mean_absolute_difference: 0.0,
            issues: vec![MetamorphicIssue::OutputLengthMismatch {
                original: original.len(),
                transformed: transformed.len(),
            }],
        });
    }

    if let MetamorphicRelation::Equivariant { scale, offset } = relation {
        if !scale.is_finite() || !offset.is_finite() {
            return Err(VeritasError::InvalidConfiguration(
                "equivariance scale and offset must be finite".into(),
            ));
        }
    }

    let mut issues = Vec::new();
    let mut absolute_differences = Vec::new();
    let mut relative_differences = Vec::new();
    let mut monotonicity_violations = 0;
    let mut invalid_expected_values = 0;
    let mut non_finite_values = 0;

    for (&before, &after) in original.iter().zip(transformed.iter()) {
        if !before.is_finite() || !after.is_finite() {
            non_finite_values += 1;
            continue;
        }

        let expected = match relation {
            MetamorphicRelation::Invariant
            | MetamorphicRelation::ApproximateEquality => before,

            MetamorphicRelation::Equivariant { scale, offset } => {
                scale.mul_add(before, *offset)
            }

            MetamorphicRelation::MonotonicIncreasing
            | MetamorphicRelation::MonotonicDecreasing => before,
        };

        if !expected.is_finite() {
            invalid_expected_values += 1;
            continue;
        }

        let difference = (after - expected).abs();

        if !difference.is_finite() {
            invalid_expected_values += 1;
            continue;
        }

        let relative_difference =
            difference / (after.abs().max(expected.abs()) + config.epsilon);

        absolute_differences.push(difference);
        relative_differences.push(relative_difference);

        match relation {
            MetamorphicRelation::MonotonicIncreasing => {
                if after < before
                    && !approximately_equal(after, before, config)
                {
                    monotonicity_violations += 1;
                }
            }

            MetamorphicRelation::MonotonicDecreasing => {
                if after > before
                    && !approximately_equal(after, before, config)
                {
                    monotonicity_violations += 1;
                }
            }

            _ => {}
        }
    }

    if non_finite_values > 0 {
        issues.push(MetamorphicIssue::NonFiniteOutputs {
            count: non_finite_values,
        });
    }

    if invalid_expected_values > 0 {
        issues.push(MetamorphicIssue::InvalidExpectedOutput {
            count: invalid_expected_values,
        });
    }

    let max_absolute_difference = absolute_differences
        .iter()
        .copied()
        .fold(0.0_f64, f64::max);

    let max_relative_difference = relative_differences
        .iter()
        .copied()
        .fold(0.0_f64, f64::max);

    let mean_absolute_difference =
        if absolute_differences.is_empty() {
            0.0
        } else {
            let mut mean = 0.0_f64;

            for (index, value) in
                absolute_differences.iter().enumerate()
            {
                mean += (*value - mean) / (index + 1) as f64;
            }

            mean
        };

    if monotonicity_violations > 0 {
        issues.push(MetamorphicIssue::MonotonicityViolation {
            count: monotonicity_violations,
        });
    }

    let is_order_relation = matches!(
        relation,
        MetamorphicRelation::MonotonicIncreasing
            | MetamorphicRelation::MonotonicDecreasing
    );

    if !is_order_relation
        && absolute_differences.iter().zip(relative_differences.iter()).any(
            |(&absolute, &relative)| {
                absolute > config.absolute_tolerance
                    && relative > config.relative_tolerance
            },
        )
    {
        issues.push(MetamorphicIssue::RelationViolation {
            max_absolute_difference,
            max_relative_difference,
        });
    }

    let passed = issues.is_empty();

    Ok(MetamorphicCheckResult {
        passed,
        compared_values: absolute_differences.len(),
        max_absolute_difference,
        max_relative_difference,
        mean_absolute_difference,
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invariant_relation_passes() {
        let values = [1.0, 2.0, 3.0];

        let result = check_metamorphic_relation(
            &values,
            &values,
            &MetamorphicRelation::Invariant,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(result.passed);
        assert_eq!(result.compared_values, 3);
    }

    #[test]
    fn invariant_relation_detects_difference() {
        let original = [1.0, 2.0];
        let transformed = [1.0, 4.0];

        let result = check_metamorphic_relation(
            &original,
            &transformed,
            &MetamorphicRelation::Invariant,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(!result.passed);
    }

    #[test]
    fn equivariant_relation_passes() {
        let original = [1.0, 2.0, 3.0];
        let transformed = [3.0, 5.0, 7.0];

        let relation = MetamorphicRelation::Equivariant {
            scale: 2.0,
            offset: 1.0,
        };

        let result = check_metamorphic_relation(
            &original,
            &transformed,
            &relation,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(result.passed);
    }

    #[test]
    fn detects_monotonicity_violation() {
        let original = [1.0, 2.0, 3.0];
        let transformed = [2.0, 1.0, 4.0];

        let result = check_metamorphic_relation(
            &original,
            &transformed,
            &MetamorphicRelation::MonotonicIncreasing,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(!result.passed);
    }

    #[test]
    fn detects_non_finite_outputs() {
        let original = [1.0, 2.0];
        let transformed = [1.0, f64::NAN];

        let result = check_metamorphic_relation(
            &original,
            &transformed,
            &MetamorphicRelation::Invariant,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(!result.passed);
    }

    #[test]
    fn rejects_empty_outputs() {
        let result = check_metamorphic_relation(
            &[],
            &[],
            &MetamorphicRelation::Invariant,
            &MetamorphicCheckConfig::default(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn reports_length_mismatch() {
        let result = check_metamorphic_relation(
            &[1.0, 2.0],
            &[1.0],
            &MetamorphicRelation::Invariant,
            &MetamorphicCheckConfig::default(),
        )
        .unwrap();

        assert!(!result.passed);
        assert!(matches!(
            result.issues[0],
            MetamorphicIssue::OutputLengthMismatch { .. }
        ));
    }

    #[test]
    fn rejects_invalid_configuration() {
        let config = MetamorphicCheckConfig {
            epsilon: -1.0,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }
}
