
use veritas_gradient::{
    GradientCheckConfig,
    GradientIssue,
    check_gradient,
};

#[test]
fn accepts_healthy_gradients() {
    let gradients = [0.12, -0.34, 0.56, -0.78];

    let result = check_gradient(
        &gradients,
        &GradientCheckConfig::default(),
    );

    assert!(result.is_ok());

    let result = result.unwrap();

    assert!(result.passed);
    assert_eq!(result.statistics.total_values, 4);
    assert_eq!(result.statistics.finite_values, 4);
}

#[test]
fn detects_nan_gradient() {
    let gradients = [0.12, f64::NAN, 0.56];

    let result = check_gradient(
        &gradients,
        &GradientCheckConfig::default(),
    )
    .unwrap();

    assert!(!result.passed);

    assert!(
        result.issues.contains(&GradientIssue::NonFiniteValue)
    );
}

#[test]
fn detects_infinite_gradient() {
    let gradients = [0.12, f64::INFINITY, 0.56];

    let result = check_gradient(
        &gradients,
        &GradientCheckConfig::default(),
    )
    .unwrap();

    assert!(!result.passed);

    assert!(
        result.issues.contains(&GradientIssue::NonFiniteValue)
    );
}

#[test]
fn detects_vanishing_gradients() {
    let gradients = [1.0e-15, 2.0e-15, 3.0e-15];

    let mut config = GradientCheckConfig::default();
    config.min_l2_norm = Some(1.0e-6);

    let result = check_gradient(&gradients, &config).unwrap();

    assert!(!result.passed);
}

#[test]
fn detects_exploding_gradients() {
    let gradients = [1.0e6, -2.0e6, 3.0e6];

    let mut config = GradientCheckConfig::default();
    config.max_l2_norm = Some(100.0);

    let result = check_gradient(&gradients, &config).unwrap();

    assert!(!result.passed);
}

#[test]
fn rejects_empty_gradient_vectors() {
    let gradients: [f64; 0] = [];

    let result = check_gradient(
        &gradients,
        &GradientCheckConfig::default(),
    );

    assert!(result.is_err());
}

#[test]
fn rejects_invalid_gradient_configuration() {
    let gradients = [0.1, 0.2, 0.3];

    let mut config = GradientCheckConfig::default();
    config.epsilon = -1.0;

    let result = check_gradient(&gradients, &config);

    assert!(result.is_err());
}

#[test]
fn detects_zero_gradient_ratio() {
    let gradients = [0.0, 0.0, 0.0, 1.0];

    let mut config = GradientCheckConfig::default();
    config.max_zero_ratio = Some(0.5);

    let result = check_gradient(&gradients, &config).unwrap();

    assert!(!result.passed);
}

#[test]
fn reports_gradient_statistics() {
    let gradients = [3.0, 4.0];

    let result = check_gradient(
        &gradients,
        &GradientCheckConfig::default(),
    )
    .unwrap();

    assert_eq!(result.statistics.total_values, 2);
    assert_eq!(result.statistics.finite_values, 2);
    assert_eq!(result.statistics.zero_values, 0);
    assert_eq!(result.statistics.l2_norm, 5.0);
}
