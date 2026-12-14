
use veritas_numerical::{
    NumericalCheckConfig,
    check_numerical_stability,
    stable_l2_norm,
    stable_mean_absolute_error,
    stable_relative_l2_error,
};

#[test]
fn verifies_identical_outputs() {
    let computed = [1.0, 2.0, 3.0];
    let reference = [1.0, 2.0, 3.0];

    let config = NumericalCheckConfig::default();

    let result =
        check_numerical_stability(&computed, &reference, &config);

    assert!(result.is_ok());

    let result = result.unwrap();

    assert_eq!(result.relative_l2_error, 0.0);
}

#[test]
fn detects_output_deviation() {
    let computed = [1.0, 2.1, 3.0];
    let reference = [1.0, 2.0, 3.0];

    let config = NumericalCheckConfig::default();

    let result =
        check_numerical_stability(&computed, &reference, &config)
            .unwrap();

    assert!(result.relative_l2_error > 0.0);
}

#[test]
fn stable_norm_handles_large_values() {
    let norm = stable_l2_norm(&[
        1.0e300,
        1.0e300,
        1.0e300,
    ])
    .unwrap();

    assert!(norm.is_finite());
    assert!(norm > 1.0e300);
}

#[test]
fn stable_norm_handles_small_values() {
    let norm = stable_l2_norm(&[
        1.0e-300,
        1.0e-300,
    ])
    .unwrap();

    assert!(norm.is_finite());
    assert!(norm > 0.0);
}

#[test]
fn relative_error_handles_extreme_opposite_values() {
    let error = stable_relative_l2_error(
        &[f64::MAX],
        &[-f64::MAX],
    )
    .unwrap();

    assert!(error.is_finite());
    assert!((error - 2.0).abs() < 1.0e-12);
}

#[test]
fn mean_absolute_error_handles_large_values() {
    let error = stable_mean_absolute_error(
        &[1.0e300, 2.0e300],
        &[0.0, 0.0],
    )
    .unwrap();

    assert!(error.is_finite());
    assert!(error > 0.0);
}

#[test]
fn rejects_mismatched_vectors() {
    let result = stable_relative_l2_error(
        &[1.0, 2.0],
        &[1.0],
    );

    assert!(result.is_err());
}

#[test]
fn numerical_check_config_is_valid_by_default() {
    let config = NumericalCheckConfig::default();

    assert!(config.validate().is_ok());
}

#[test]
fn rejects_nan_in_numerical_utilities() {
    let result = stable_l2_norm(&[1.0, f64::NAN]);

    assert!(result.is_err());
}
