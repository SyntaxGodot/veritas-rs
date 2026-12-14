
use serde::{Deserialize, Serialize};
use veritas_core::{VeritasError, VeritasResult};

/// Configuration for statistical drift detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftCheckConfig {
    /// Minimum number of finite observations required in each sample.
    pub min_samples: usize,

    /// Number of histogram bins used for PSI.
    pub bins: usize,

    /// Maximum acceptable Population Stability Index.
    pub max_psi: f64,

    /// Maximum acceptable standardized mean difference.
    pub max_standardized_mean_difference: f64,

    /// Positive smoothing value added to histogram counts.
    pub smoothing: f64,
}

impl Default for DriftCheckConfig {
    fn default() -> Self {
        Self {
            min_samples: 30,
            bins: 10,
            max_psi: 0.2,
            max_standardized_mean_difference: 0.5,
            smoothing: 1e-6,
        }
    }
}

impl DriftCheckConfig {
    /// Validates the drift detection configuration.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.min_samples == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "min_samples must be greater than zero".into(),
            ));
        }

        if self.bins < 2 {
            return Err(VeritasError::InvalidConfiguration(
                "bins must be at least two".into(),
            ));
        }

        if !self.max_psi.is_finite() || self.max_psi < 0.0 {
            return Err(VeritasError::InvalidConfiguration(
                "max_psi must be finite and non-negative".into(),
            ));
        }

        if !self.max_standardized_mean_difference.is_finite()
            || self.max_standardized_mean_difference < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "max_standardized_mean_difference must be finite and non-negative".into(),
            ));
        }

        if !self.smoothing.is_finite() || self.smoothing <= 0.0 {
            return Err(VeritasError::InvalidConfiguration(
                "smoothing must be finite and positive".into(),
            ));
        }

        Ok(())
    }
}

/// Overall drift detection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriftStatus {
    /// No configured drift threshold was exceeded.
    Stable,

    /// One or more configured drift thresholds were exceeded.
    DriftDetected,

    /// There was insufficient finite data to perform the analysis.
    InsufficientData,

    /// Input data contained non-finite observations.
    InvalidData,
}

/// A detected distribution drift issue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DriftIssue {
    /// Reference data contains non-finite observations.
    NonFiniteReferenceValues {
        /// Number of invalid reference observations.
        count: usize,
    },

    /// Current data contains non-finite observations.
    NonFiniteCurrentValues {
        /// Number of invalid current observations.
        count: usize,
    },

    /// The reference sample contains too few finite observations.
    InsufficientReferenceSamples {
        /// Number of available finite observations.
        observed: usize,

        /// Required minimum.
        minimum: usize,
    },

    /// The current sample contains too few finite observations.
    InsufficientCurrentSamples {
        /// Number of available finite observations.
        observed: usize,

        /// Required minimum.
        minimum: usize,
    },

    /// Population Stability Index exceeds its threshold.
    ExcessivePsi {
        /// Observed PSI.
        observed: f64,

        /// Configured maximum PSI.
        maximum: f64,
    },

    /// Standardized mean difference exceeds its threshold.
    ExcessiveMeanDifference {
        /// Observed standardized mean difference.
        observed: f64,

        /// Configured maximum.
        maximum: f64,
    },
}

/// Statistical information about reference and current distributions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftStatistics {
    /// Number of finite reference observations.
    pub reference_samples: usize,

    /// Number of finite current observations.
    pub current_samples: usize,

    /// Number of non-finite reference observations.
    pub non_finite_reference: usize,

    /// Number of non-finite current observations.
    pub non_finite_current: usize,

    /// Mean of the reference sample.
    pub reference_mean: f64,

    /// Mean of the current sample.
    pub current_mean: f64,

    /// Population standard deviation of the reference sample.
    pub reference_std_dev: f64,

    /// Population standard deviation of the current sample.
    pub current_std_dev: f64,

    /// Population Stability Index.
    pub psi: f64,

    /// Absolute standardized mean difference.
    pub standardized_mean_difference: f64,
}

/// Result of a distribution drift analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DriftCheckResult {
    /// Overall detection status.
    pub status: DriftStatus,

    /// Computed distribution statistics.
    pub statistics: DriftStatistics,

    /// Detected issues.
    pub issues: Vec<DriftIssue>,
}

/// Computes a stable mean and population standard deviation.
///
/// Values are normalized by their maximum absolute magnitude
/// before calculating moments to reduce overflow risk.
fn stable_mean_std(values: &[f64]) -> (f64, f64) {
    let scale = values
        .iter()
        .map(|value| value.abs())
        .fold(0.0_f64, f64::max);

    if scale == 0.0 {
        return (0.0, 0.0);
    }

    let mut mean = 0.0_f64;
    let mut sum_squared_deviations = 0.0_f64;

    for (index, value) in values.iter().enumerate() {
        let normalized = value / scale;
        let count = (index + 1) as f64;
        let delta = normalized - mean;

        mean += delta / count;

        let delta_after = normalized - mean;
        sum_squared_deviations += delta * delta_after;
    }

    let variance =
        (sum_squared_deviations / values.len() as f64).max(0.0);

    (mean * scale, variance.sqrt() * scale)
}

/// Calculates standardized mean difference.
///
/// Both samples are normalized using a shared scale before
/// computing the difference, avoiding unnecessary overflow.
fn standardized_mean_difference(
    reference: &[f64],
    current: &[f64],
) -> f64 {
    let (reference_mean, reference_std) =
        stable_mean_std(reference);

    let (current_mean, current_std) =
        stable_mean_std(current);

    let scale = reference_mean
        .abs()
        .max(current_mean.abs())
        .max(reference_std)
        .max(current_std);

    if scale == 0.0 {
        return 0.0;
    }

    let mean_difference =
        (reference_mean / scale - current_mean / scale).abs();

    let pooled_variance = 0.5
        * ((reference_std / scale).powi(2)
            + (current_std / scale).powi(2));

    if pooled_variance == 0.0 {
        if mean_difference == 0.0 {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        mean_difference / pooled_variance.sqrt()
    }
}

/// Assigns a value to a reference-defined histogram bin.
fn bin_index(
    value: f64,
    minimum: f64,
    maximum: f64,
    bins: usize,
) -> usize {
    if minimum == maximum {
        return if value <= minimum { 0 } else { bins - 1 };
    }

    // Halving before subtraction avoids overflow in maximum - minimum.
    let lower = minimum * 0.5;
    let upper = maximum * 0.5;
    let normalized = (value * 0.5 - lower) / (upper - lower);

    if normalized <= 0.0 {
        0
    } else if normalized >= 1.0 {
        bins - 1
    } else {
        ((normalized * bins as f64).floor() as usize)
            .min(bins - 1)
    }
}

/// Computes Population Stability Index using reference-defined bins.
fn population_stability_index(
    reference: &[f64],
    current: &[f64],
    bins: usize,
    smoothing: f64,
) -> f64 {
    let minimum = reference
        .iter()
        .copied()
        .fold(f64::INFINITY, f64::min);

    let maximum = reference
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);

    let mut reference_counts = vec![0_usize; bins];
    let mut current_counts = vec![0_usize; bins];

    for value in reference {
        reference_counts[bin_index(*value, minimum, maximum, bins)] += 1;
    }

    for value in current {
        current_counts[bin_index(*value, minimum, maximum, bins)] += 1;
    }

    let reference_total = reference.len() as f64;
    let current_total = current.len() as f64;
    let smoothing_total = smoothing * bins as f64;

    let mut psi = 0.0_f64;

    for index in 0..bins {
        let reference_probability =
            (reference_counts[index] as f64 + smoothing)
                / (reference_total + smoothing_total);

        let current_probability =
            (current_counts[index] as f64 + smoothing)
                / (current_total + smoothing_total);

        psi += (current_probability - reference_probability)
            * (current_probability / reference_probability).ln();
    }

    psi
}

/// Detects statistical drift between reference and current samples.
///
/// Non-finite values are excluded from statistical calculations
/// and reported as issues. Detection requires enough finite
/// observations in both samples.
///
/// PSI bins are defined by the reference sample's minimum and
/// maximum values. Values outside that range are assigned to
/// the nearest edge bin.
///
/// # Errors
///
/// Returns an error if either input is empty or the configuration
/// is invalid.
pub fn detect_drift(
    reference: &[f64],
    current: &[f64],
    config: &DriftCheckConfig,
) -> VeritasResult<DriftCheckResult> {
    config.validate()?;

    if reference.is_empty() || current.is_empty() {
        return Err(VeritasError::InvalidInput(
            "reference and current samples must not be empty".into(),
        ));
    }

    let finite_reference: Vec<f64> = reference
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .collect();

    let finite_current: Vec<f64> = current
        .iter()
        .copied()
        .filter(|value| value.is_finite())
        .collect();

    let non_finite_reference = reference.len() - finite_reference.len();
    let non_finite_current = current.len() - finite_current.len();

    let mut issues = Vec::new();

    if non_finite_reference > 0 {
        issues.push(DriftIssue::NonFiniteReferenceValues {
            count: non_finite_reference,
        });
    }

    if non_finite_current > 0 {
        issues.push(DriftIssue::NonFiniteCurrentValues {
            count: non_finite_current,
        });
    }

    let insufficient_reference =
        finite_reference.len() < config.min_samples;

    let insufficient_current =
        finite_current.len() < config.min_samples;

    if insufficient_reference {
        issues.push(DriftIssue::InsufficientReferenceSamples {
            observed: finite_reference.len(),
            minimum: config.min_samples,
        });
    }

    if insufficient_current {
        issues.push(DriftIssue::InsufficientCurrentSamples {
            observed: finite_current.len(),
            minimum: config.min_samples,
        });
    }

    // Avoid reporting misleading drift statistics when sample
    // sizes are insufficient.
    if insufficient_reference || insufficient_current {
        return Ok(DriftCheckResult {
            status: DriftStatus::InsufficientData,
            statistics: DriftStatistics {
                reference_samples: finite_reference.len(),
                current_samples: finite_current.len(),
                non_finite_reference,
                non_finite_current,
                reference_mean: 0.0,
                current_mean: 0.0,
                reference_std_dev: 0.0,
                current_std_dev: 0.0,
                psi: 0.0,
                standardized_mean_difference: 0.0,
            },
            issues,
        });
    }

    let (reference_mean, reference_std_dev) =
        stable_mean_std(&finite_reference);

    let (current_mean, current_std_dev) =
        stable_mean_std(&finite_current);

    let psi = population_stability_index(
        &finite_reference,
        &finite_current,
        config.bins,
        config.smoothing,
    );

    let mean_difference = standardized_mean_difference(
        &finite_reference,
        &finite_current,
    );

    if psi > config.max_psi {
        issues.push(DriftIssue::ExcessivePsi {
            observed: psi,
            maximum: config.max_psi,
        });
    }

    if mean_difference > config.max_standardized_mean_difference {
        issues.push(DriftIssue::ExcessiveMeanDifference {
            observed: mean_difference,
            maximum: config.max_standardized_mean_difference,
        });
    }

    let status = if non_finite_reference > 0 || non_finite_current > 0 {
        DriftStatus::InvalidData
    } else if issues.iter().any(|issue| {
        matches!(
            issue,
            DriftIssue::ExcessivePsi { .. }
                | DriftIssue::ExcessiveMeanDifference { .. }
        )
    }) {
        DriftStatus::DriftDetected
    } else {
        DriftStatus::Stable
    };

    Ok(DriftCheckResult {
        status,
        statistics: DriftStatistics {
            reference_samples: finite_reference.len(),
            current_samples: finite_current.len(),
            non_finite_reference,
            non_finite_current,
            reference_mean,
            current_mean,
            reference_std_dev,
            current_std_dev,
            psi,
            standardized_mean_difference: mean_difference,
        },
        issues,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> DriftCheckConfig {
        DriftCheckConfig {
            min_samples: 5,
            ..Default::default()
        }
    }

    #[test]
    fn identical_samples_are_stable() {
        let sample = [1.0, 2.0, 3.0, 4.0, 5.0];

        let result =
            detect_drift(&sample, &sample, &test_config()).unwrap();

        assert_eq!(result.status, DriftStatus::Stable);
        assert_eq!(result.statistics.psi, 0.0);
    }

    #[test]
    fn detects_distribution_shift() {
        let reference = [1.0, 2.0, 3.0, 4.0, 5.0];
        let current = [20.0, 21.0, 22.0, 23.0, 24.0];

        let result =
            detect_drift(&reference, &current, &test_config()).unwrap();

        assert_eq!(result.status, DriftStatus::DriftDetected);
        assert!(result.statistics.psi > 0.0);
    }

    #[test]
    fn reports_non_finite_values() {
        let reference = [1.0, 2.0, 3.0, 4.0, 5.0];
        let current = [1.0, 2.0, f64::NAN, 4.0, 5.0, 6.0];

        let result =
            detect_drift(&reference, &current, &test_config()).unwrap();

        assert_eq!(result.status, DriftStatus::InvalidData);
        assert_eq!(result.statistics.non_finite_current, 1);
    }

    #[test]
    fn reports_insufficient_samples() {
        let reference = [1.0, 2.0];
        let current = [1.0, 2.0, 3.0];

        let result =
            detect_drift(&reference, &current, &test_config()).unwrap();

        assert_eq!(result.status, DriftStatus::InsufficientData);
    }

    #[test]
    fn detects_mean_shift() {
        let reference = [1.0, 2.0, 3.0, 4.0, 5.0];
        let current = [10.0, 11.0, 12.0, 13.0, 14.0];

        let result =
            detect_drift(&reference, &current, &test_config()).unwrap();

        assert!(
            result.statistics.standardized_mean_difference > 0.5
        );
    }

    #[test]
    fn rejects_empty_samples() {
        assert!(
            detect_drift(&[], &[1.0], &test_config()).is_err()
        );
    }

    #[test]
    fn rejects_invalid_configuration() {
        let config = DriftCheckConfig {
            bins: 1,
            ..Default::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn handles_constant_reference_sample() {
        let reference = [2.0, 2.0, 2.0, 2.0, 2.0];
        let current = [2.0, 2.0, 2.0, 2.0, 2.0];

        let result =
            detect_drift(&reference, &current, &test_config()).unwrap();

        assert_eq!(result.status, DriftStatus::Stable);
        assert_eq!(result.statistics.psi, 0.0);
    }
}
