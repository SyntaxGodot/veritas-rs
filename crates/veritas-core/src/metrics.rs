
use crate::{VeritasError, VeritasResult};

/// Computes the fraction of finite values in a non-empty slice.
///
/// NaN and infinite values are counted as non-finite.
///
/// # Errors
///
/// Returns an error when the input slice is empty.
pub fn finite_value_ratio(values: &[f64]) -> VeritasResult<f64> {
    if values.is_empty() {
        return Err(VeritasError::InvalidInput(
            "Cannot calculate finite-value ratio for an empty slice.".to_owned(),
        ));
    }

    let finite_count = values.iter().filter(|value| value.is_finite()).count();

    Ok(finite_count as f64 / values.len() as f64)
}

/// Computes the relative L2 error between two numerical vectors.
///
/// Formula:
///
/// `||actual - reference||_2 / (||reference||_2 + epsilon)`
///
/// # Errors
///
/// Returns an error when:
/// - The vectors have different lengths.
/// - The vectors are empty.
/// - Either vector contains non-finite values.
/// - Epsilon is not finite and strictly positive.
/// - The calculation produces a non-finite result.
pub fn relative_l2_error(
    actual: &[f64],
    reference: &[f64],
    epsilon: f64,
) -> VeritasResult<f64> {
    validate_epsilon(epsilon)?;

    if actual.is_empty() || reference.is_empty() {
        return Err(VeritasError::InvalidInput(
            "Relative error requires non-empty vectors.".to_owned(),
        ));
    }

    if actual.len() != reference.len() {
        return Err(VeritasError::InvalidInput(
            "Actual and reference vectors must have equal lengths.".to_owned(),
        ));
    }

    validate_finite_values(actual)?;
    validate_finite_values(reference)?;

    let squared_error = actual
        .iter()
        .zip(reference.iter())
        .map(|(a, b)| (a - b).powi(2))
        .sum::<f64>();

    let squared_reference_norm = reference
        .iter()
        .map(|value| value.powi(2))
        .sum::<f64>();

    let result = squared_error.sqrt()
        / (squared_reference_norm.sqrt() + epsilon);

    if !result.is_finite() {
        return Err(VeritasError::NumericalFailure(
            "Relative L2 error produced a non-finite result.".to_owned(),
        ));
    }

    Ok(result)
}

/// Computes the arithmetic mean and population standard deviation.
///
/// Uses Welford's online algorithm to improve numerical stability.
///
/// # Errors
///
/// Returns an error for empty input, non-finite values,
/// or non-finite computed statistics.
pub fn mean_and_std(values: &[f64]) -> VeritasResult<(f64, f64)> {
    if values.is_empty() {
        return Err(VeritasError::InvalidInput(
            "Statistics require at least one observation.".to_owned(),
        ));
    }

    let mut mean = 0.0;
    let mut sum_squared_deviations = 0.0;

    for (index, value) in values.iter().enumerate() {
        if !value.is_finite() {
            return Err(VeritasError::InvalidInput(
                "Statistical input contains a non-finite value.".to_owned(),
            ));
        }

        let count = (index + 1) as f64;
        let delta = value - mean;

        mean += delta / count;

        let delta_after_update = value - mean;
        sum_squared_deviations += delta * delta_after_update;
    }

    let variance = (sum_squared_deviations / values.len() as f64).max(0.0);
    let standard_deviation = variance.sqrt();

    if !mean.is_finite() || !standard_deviation.is_finite() {
        return Err(VeritasError::NumericalFailure(
            "Statistical calculation produced a non-finite result.".to_owned(),
        ));
    }

    Ok((mean, standard_deviation))
}

/// Computes the population coefficient of variation.
///
/// Formula:
///
/// `standard_deviation / (abs(mean) + epsilon)`
///
/// # Errors
///
/// Returns an error when epsilon or the observations are invalid.
pub fn coefficient_of_variation(
    values: &[f64],
    epsilon: f64,
) -> VeritasResult<f64> {
    validate_epsilon(epsilon)?;

    let (mean, standard_deviation) = mean_and_std(values)?;

    let result = standard_deviation / (mean.abs() + epsilon);

    if !result.is_finite() {
        return Err(VeritasError::NumericalFailure(
            "Coefficient of variation produced a non-finite result.".to_owned(),
        ));
    }

    Ok(result)
}

fn validate_epsilon(epsilon: f64) -> VeritasResult<()> {
    if !epsilon.is_finite() || epsilon <= 0.0 {
        return Err(VeritasError::InvalidInput(
            "Epsilon must be finite and strictly positive.".to_owned(),
        ));
    }

    Ok(())
}

fn validate_finite_values(values: &[f64]) -> VeritasResult<()> {
    if values.iter().any(|value| !value.is_finite()) {
        return Err(VeritasError::InvalidInput(
            "Numerical input contains a non-finite value.".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_value_ratio_counts_finite_values() {
        let values = [1.0, f64::NAN, 3.0, f64::INFINITY];

        let ratio = finite_value_ratio(&values).unwrap();

        assert_eq!(ratio, 0.5);
    }

    #[test]
    fn finite_value_ratio_rejects_empty_input() {
        assert!(finite_value_ratio(&[]).is_err());
    }

    #[test]
    fn relative_error_is_zero_for_identical_vectors() {
        let values = [1.0, 2.0, 3.0];

        let error = relative_l2_error(&values, &values, 1e-12).unwrap();

        assert_eq!(error, 0.0);
    }

    #[test]
    fn relative_error_detects_deviation() {
        let actual = [2.0, 4.0];
        let reference = [1.0, 2.0];

        let error =
            relative_l2_error(&actual, &reference, 1e-12).unwrap();

        assert!(error > 0.0);
    }

    #[test]
    fn relative_error_rejects_mismatched_lengths() {
        assert!(
            relative_l2_error(&[1.0], &[1.0, 2.0], 1e-12).is_err()
        );
    }

    #[test]
    fn relative_error_rejects_non_finite_values() {
        assert!(
            relative_l2_error(
                &[f64::NAN],
                &[1.0],
                1e-12
            )
            .is_err()
        );
    }

    #[test]
    fn mean_and_std_calculate_population_statistics() {
        let values = [2.0, 4.0, 6.0];

        let (mean, std) = mean_and_std(&values).unwrap();

        assert!((mean - 4.0).abs() < 1e-12);
        assert!((std - (8.0_f64 / 3.0).sqrt()).abs() < 1e-12);
    }

    #[test]
    fn coefficient_of_variation_is_zero_for_constant_values() {
        let values = [5.0, 5.0, 5.0];

        let cv = coefficient_of_variation(&values, 1e-12).unwrap();

        assert_eq!(cv, 0.0);
    }

    #[test]
    fn coefficient_of_variation_rejects_invalid_epsilon() {
        let values = [1.0, 2.0, 3.0];

        assert!(coefficient_of_variation(&values, 0.0).is_err());
        assert!(
            coefficient_of_variation(&values, f64::NAN).is_err()
        );
    }
}
