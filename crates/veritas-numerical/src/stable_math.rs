
#![forbid(unsafe_code)]

//! Numerically stable mathematical utilities.
//!
//! These functions reduce intermediate overflow and underflow risks.
//! They do not guarantee that every mathematically valid result can
//! be represented by an `f64`.

/// Errors produced by stable numerical operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StableMathError {
    /// Input vectors have different lengths.
    LengthMismatch {
        /// Length of the first vector.
        left: usize,
        /// Length of the second vector.
        right: usize,
    },

    /// An input contains a NaN or infinity.
    NonFiniteInput,

    /// An operation requires at least one value.
    EmptyInput,
}

impl std::fmt::Display for StableMathError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>)
        -> std::fmt::Result
    {
        match self {
            Self::LengthMismatch { left, right } => {
                write!(
                    formatter,
                    "Vector length mismatch: {left} != {right}"
                )
            }
            Self::NonFiniteInput => {
                write!(formatter, "Input contains a non-finite value")
            }
            Self::EmptyInput => {
                write!(formatter, "Input must not be empty")
            }
        }
    }
}

impl std::error::Error for StableMathError {}

/// Calculates an L2 norm using scaled sum-of-squares accumulation.
///
/// The result may still be infinity if the true norm exceeds
/// the maximum representable `f64`.
pub fn stable_l2_norm(values: &[f64]) -> Result<f64, StableMathError> {
    if values.is_empty() {
        return Err(StableMathError::EmptyInput);
    }

    if values.iter().any(|value| !value.is_finite()) {
        return Err(StableMathError::NonFiniteInput);
    }

    let mut scale = 0.0_f64;
    let mut sum_squares = 1.0_f64;

    for &value in values {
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
        return Ok(0.0);
    }

    Ok(scale * sum_squares.sqrt())
}

/// Calculates relative L2 error without directly subtracting
/// potentially extreme input values.
///
/// Formula:
///
/// `||computed - reference||₂ / ||reference||₂`
///
/// If the reference norm is zero, the result is zero when both
/// vectors are zero and infinity otherwise.
pub fn stable_relative_l2_error(
    computed: &[f64],
    reference: &[f64],
) -> Result<f64, StableMathError> {
    validate_pair(computed, reference)?;

    let scale = computed
        .iter()
        .chain(reference.iter())
        .fold(0.0_f64, |maximum, value| {
            maximum.max(value.abs())
        });

    if scale == 0.0 {
        return Ok(0.0);
    }

    let mut difference_norm = 0.0_f64;
    let mut reference_norm = 0.0_f64;

    for (&computed_value, &reference_value) in
        computed.iter().zip(reference.iter())
    {
        // Scaling before subtraction avoids overflow when values
        // have opposite signs and very large magnitudes.
        let normalized_computed = computed_value / scale;
        let normalized_reference = reference_value / scale;

        difference_norm = difference_norm.hypot(
            normalized_computed - normalized_reference
        );

        reference_norm = reference_norm.hypot(normalized_reference);
    }

    if reference_norm == 0.0 {
        return Ok(if difference_norm == 0.0 {
            0.0
        } else {
            f64::INFINITY
        });
    }

    Ok(difference_norm / reference_norm)
}

/// Calculates mean absolute error with scaled accumulation.
pub fn stable_mean_absolute_error(
    computed: &[f64],
    reference: &[f64],
) -> Result<f64, StableMathError> {
    validate_pair(computed, reference)?;

    if computed.is_empty() {
        return Err(StableMathError::EmptyInput);
    }

    let scale = computed
        .iter()
        .chain(reference.iter())
        .fold(0.0_f64, |maximum, value| {
            maximum.max(value.abs())
        });

    if scale == 0.0 {
        return Ok(0.0);
    }

    let normalized_sum: f64 = computed
        .iter()
        .zip(reference.iter())
        .map(|(&left, &right)| {
            (left / scale - right / scale).abs()
        })
        .sum();

    let normalized_mean = normalized_sum / computed.len() as f64;

    Ok(scale * normalized_mean)
}

fn validate_pair(
    left: &[f64],
    right: &[f64],
) -> Result<(), StableMathError> {
    if left.len() != right.len() {
        return Err(StableMathError::LengthMismatch {
            left: left.len(),
            right: right.len(),
        });
    }

    if left.iter().chain(right.iter()).any(|value| !value.is_finite()) {
        return Err(StableMathError::NonFiniteInput);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_normal_l2_norm() {
        let result = stable_l2_norm(&[3.0, 4.0]).unwrap();
        assert_eq!(result, 5.0);
    }

    #[test]
    fn handles_very_large_values() {
        let result = stable_l2_norm(&[
            1.0e300,
            1.0e300,
        ])
        .unwrap();

        assert!(result.is_finite());
        assert!(result > 1.0e300);
    }

    #[test]
    fn handles_very_small_values() {
        let result = stable_l2_norm(&[
            1.0e-300,
            1.0e-300,
        ])
        .unwrap();

        assert!(result > 0.0);
        assert!(result.is_finite());
    }

    #[test]
    fn calculates_relative_error() {
        let computed = [2.0, 4.0];
        let reference = [1.0, 2.0];

        let result =
            stable_relative_l2_error(&computed, &reference).unwrap();

        assert!((result - 1.0).abs() < 1.0e-12);
    }

    #[test]
    fn handles_opposite_extreme_values() {
        let computed = [f64::MAX];
        let reference = [-f64::MAX];

        let result =
            stable_relative_l2_error(&computed, &reference).unwrap();

        assert!(result.is_finite());
        assert!((result - 2.0).abs() < 1.0e-12);
    }

    #[test]
    fn zero_reference_returns_infinity_for_nonzero_computed() {
        let result =
            stable_relative_l2_error(&[1.0], &[0.0]).unwrap();

        assert_eq!(result, f64::INFINITY);
    }

    #[test]
    fn zero_vectors_have_zero_relative_error() {
        let result =
            stable_relative_l2_error(&[0.0, 0.0], &[0.0, 0.0])
                .unwrap();

        assert_eq!(result, 0.0);
    }

    #[test]
    fn calculates_mean_absolute_error() {
        let result =
            stable_mean_absolute_error(&[2.0, 4.0], &[1.0, 2.0])
                .unwrap();

        assert_eq!(result, 1.5);
    }

    #[test]
    fn rejects_different_vector_lengths() {
        let result = stable_relative_l2_error(
            &[1.0, 2.0],
            &[1.0],
        );

        assert!(matches!(
            result,
            Err(StableMathError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn rejects_nan_input() {
        let result = stable_l2_norm(&[1.0, f64::NAN]);

        assert_eq!(result, Err(StableMathError::NonFiniteInput));
    }

    #[test]
    fn rejects_empty_input() {
        assert_eq!(
            stable_l2_norm(&[]),
            Err(StableMathError::EmptyInput)
        );
    }
}
