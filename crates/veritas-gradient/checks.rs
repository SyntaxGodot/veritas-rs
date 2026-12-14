
use serde::{Deserialize, Serialize};
use veritas_core::{VeritasError, VeritasResult};

/// Configuration for gradient integrity checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GradientCheckConfig {
    /// Minimum acceptable fraction of finite gradient values.
    pub min_finite_ratio: f64,

    /// Maximum acceptable fraction of zero gradient values.
    pub max_zero_ratio: Option<f64>,

    /// Minimum acceptable L2 norm.
    pub min_l2_norm: Option<f64>,

    /// Maximum acceptable L2 norm.
    pub max_l2_norm: Option<f64>,

    /// Absolute tolerance used to classify a value as zero.
    pub epsilon: f64,
}

impl Default for GradientCheckConfig {
    fn default() -> Self {
        Self {
            min_finite_ratio: 1.0,
            max_zero_ratio: None,
            min_l2_norm: None,
            max_l2_norm: None,
            epsilon: 1e-12,
        }
    }
}

impl GradientCheckConfig {
    /// Validates the configuration.
    pub fn validate(&self) -> VeritasResult<()> {
        if !self.min_finite_ratio.is_finite()
            || !(0.0..=1.0).contains(&self.min_finite_ratio)
        {
            return Err(VeritasError::InvalidConfiguration(
                "min_finite_ratio must be between 0 and 1".into(),
            ));
        }

        if !self.epsilon.is_finite() || self.epsilon < 0.0 {
            return Err(VeritasError::InvalidConfiguration(
                "epsilon must be finite and non-negative".into(),
            ));
        }

        if let Some(value) = self.max_zero_ratio {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(VeritasError::InvalidConfiguration(
                    "max_zero_ratio must be between 0 and 1".into(),
                ));
            }
        }

        if let Some(value) = self.min_l2_norm {
            if !value.is_finite() || value < 0.0 {
                return Err(VeritasError::InvalidConfiguration(
                    "min_l2_norm must be finite and non-negative".into(),
                ));
            }
        }

        if let Some(value) = self.max_l2_norm {
            if !value.is_finite() || value <= 0.0 {
                return Err(VeritasError::InvalidConfiguration(
                    "max_l2_norm must be finite and positive".into(),
                ));
            }
        }

        if let (Some(min), Some(max)) = (self.min_l2_norm, self.max_l2_norm) {
            if min > max {
                return Err(VeritasError::InvalidConfiguration(
                    "min_l2_norm cannot exceed max_l2_norm".into(),
                ));
            }
        }

        Ok(())
    }
}

/// A detected gradient integrity issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GradientIssue {
    /// The gradient contains NaN or infinite values.
    NonFiniteValues {
        /// Number of non-finite values.
        count: usize,
    },

    /// The finite-value ratio is below the configured minimum.
    InsufficientFiniteRatio {
        /// Observed finite-value ratio.
        observed: f64,
        /// Required minimum ratio.
        minimum: f64,
    },

    /// The zero-gradient ratio exceeds its configured maximum.
    ExcessiveZeroRatio {
        /// Observed zero-gradient ratio.
        observed: f64,
        /// Configured maximum ratio.
        maximum: f64,
    },

    /// The gradient norm is below the configured minimum.
    VanishingGradient {
        /// Observed L2 norm.
        observed: f64,
        /// Configured minimum norm.
        minimum: f64,
    },

    /// The gradient norm exceeds the configured maximum.
    ExplodingGradient {
        /// Observed L2 norm.
        observed: f64,
        /// Configured maximum norm.
        maximum: f64,
    },

    /// The computed L2 norm overflowed.
    NormOverflow,
}

/// Statistical information about a gradient.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GradientStatistics {
    /// Total number of gradient values.
    pub total_values: usize,

    /// Number of finite values.
    pub finite_values: usize,

    /// Number of NaN or infinite values.
    pub non_finite_values: usize,

    /// Number of finite values classified as zero.
    pub zero_values: usize,

    /// Finite values divided by total values.
    pub finite_ratio: f64,

    /// Zero values divided by finite values.
    ///
    /// Returns zero when no finite values exist.
    pub zero_ratio: f64,

    /// L2 norm of finite gradient values.
    pub l2_norm: f64,

    /// Maximum absolute finite value.
    pub max_abs: f64,

    /// Mean absolute finite value.
    pub mean_abs: f64,
}

/// Result of a gradient integrity check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GradientCheckResult {
    /// Whether the gradient passed every configured check.
    pub passed: bool,

    /// Computed gradient statistics.
    pub statistics: GradientStatistics,

    /// Detected integrity issues.
    pub issues: Vec<GradientIssue>,
}

/// Computes a numerically stable L2 norm.
///
/// Uses a scaled sum-of-squares algorithm to reduce
/// intermediate overflow and underflow.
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

/// Checks a gradient for numerical integrity.
///
/// Non-finite values are excluded from finite-value statistics,
/// but are always reported as integrity issues.
///
/// # Errors
///
/// Returns an error if the gradient is empty or the configuration
/// is invalid.
pub fn check_gradient(
    gradient: &[f64],
    config: &GradientCheckConfig,
) -> VeritasResult<GradientCheckResult> {
    config.validate()?;

    if gradient.is_empty() {
        return Err(VeritasError::InvalidInput(
            "gradient must contain at least one value".into(),
        ));
    }

    let total_values = gradient.len();

    let finite: Vec<f64> = gradient
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .collect();

    let finite_values = finite.len();
    let non_finite_values = total_values - finite_values;

    let zero_values = finite
        .iter()
        .filter(|value| value.abs() <= config.epsilon)
        .count();

    let finite_ratio = finite_values as f64 / total_values as f64;

    let zero_ratio = if finite_values == 0 {
        0.0
    } else {
        zero_values as f64 / finite_values as f64
    };

    let max_abs = finite
        .iter()
        .map(|value| value.abs())
        .fold(0.0_f64, f64::max);

    // Incremental mean avoids summing all absolute values first.
    let mut mean_abs = 0.0_f64;

    for (index, value) in finite.iter().enumerate() {
        let count = (index + 1) as f64;
        mean_abs += (value.abs() - mean_abs) / count;
    }

    let l2_norm = stable_l2_norm(&finite);

    let statistics = GradientStatistics {
        total_values,
        finite_values,
        non_finite_values,
        zero_values,
        finite_ratio,
        zero_ratio,
        l2_norm,
        max_abs,
        mean_abs,
    };

    let mut issues = Vec::new();

    if non_finite_values > 0 {
        issues.push(GradientIssue::NonFiniteValues {
            count: non_finite_values,
        });
    }

    if finite_ratio < config.min_finite_ratio {
        issues.push(GradientIssue::InsufficientFiniteRatio {
            observed: finite_ratio,
            minimum: config.min_finite_ratio,
        });
    }

    if let Some(maximum) = config.max_zero_ratio {
        if zero_ratio > maximum {
            issues.push(GradientIssue::ExcessiveZeroRatio {
                observed: zero_ratio,
                maximum,
            });
        }
    }

    if l2_norm.is_infinite() {
        issues.push(GradientIssue::NormOverflow);
    }

    if let Some(minimum) = config.min_l2_norm {
        if l2_norm < minimum {
            issues.push(GradientIssue::VanishingGradient {
                observed: l2_norm,
                minimum,
            });
        }
    }

    if let Some(maximum) = config.max_l2_norm {
        if l2_norm > maximum {
            issues.push(GradientIssue::ExplodingGradient {
                observed: l2_norm,
                maximum,
            });
        }
    }

    let passed = issues.is_empty();

    Ok(GradientCheckResult {
        passed,
        statistics,
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_finite_gradient() {
        let gradient = [0.5, -0.25, 0.75];

        let result =
            check_gradient(&gradient, &GradientCheckConfig::default())
                .unwrap();

        assert!(result.passed);
        assert_eq!(result.statistics.finite_values, 3);
        assert_eq!(result.statistics.non_finite_values, 0);
    }

    #[test]
    fn detects_nan_and_infinity() {
        let gradient = [1.0, f64::NAN, f64::INFINITY];

        let result =
            check_gradient(&gradient, &GradientCheckConfig::default())
                .unwrap();

        assert!(!result.passed);
        assert_eq!(result.statistics.non_finite_values, 2);
    }

    #[test]
    fn detects_excessive_zero_ratio() {
        let gradient = [0.0, 0.0, 1.0];

        let config = GradientCheckConfig {
            max_zero_ratio: Some(0.5),
            ..Default::default()
        };

        let result = check_gradient(&gradient, &config).unwrap();

        assert!(!result.passed);
        assert!(result.issues.iter().any(|issue| {
            matches!(issue, GradientIssue::ExcessiveZeroRatio { .. })
        }));
    }

    #[test]
    fn detects_vanishing_gradient() {
        let gradient = [1e-10, 2e-10];

        let config = GradientCheckConfig {
            min_l2_norm: Some(1e-5),
            ..Default::default()
        };

        let result = check_gradient(&gradient, &config).unwrap();

        assert!(!result.passed);
        assert!(result.issues.iter().any(|issue| {
            matches!(issue, GradientIssue::VanishingGradient { .. })
        }));
    }

    #[test]
    fn detects_exploding_gradient() {
        let gradient = [100.0, 200.0];

        let config = GradientCheckConfig {
            max_l2_norm: Some(10.0),
            ..Default::default()
        };

        let result = check_gradient(&gradient, &config).unwrap();

        assert!(!result.passed);
        assert!(result.issues.iter().any(|issue| {
            matches!(issue, GradientIssue::ExplodingGradient { .. })
        }));
    }

    #[test]
    fn stable_norm_handles_large_values() {
        let gradient = [1e200, 1e200];

        let result =
            check_gradient(&gradient, &GradientCheckConfig::default())
                .unwrap();

        assert!(result.statistics.l2_norm.is_finite());
        assert!(result.statistics.l2_norm > 1e200);
    }

    #[test]
    fn rejects_empty_gradient() {
        let result =
            check_gradient(&[], &GradientCheckConfig::default());

        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_configuration() {
        let config = GradientCheckConfig {
            min_finite_ratio: 1.5,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn all_non_finite_values_produce_zero_finite_ratio() {
        let gradient = [f64::NAN, f64::INFINITY];

        let result =
            check_gradient(&gradient, &GradientCheckConfig::default())
                .unwrap();

        assert_eq!(result.statistics.finite_ratio, 0.0);
        assert_eq!(result.statistics.zero_ratio, 0.0);
        assert!(!result.passed);
    }
}
