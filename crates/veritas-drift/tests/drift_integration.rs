
use veritas_drift::{
    DriftCheckConfig,
    DriftStatus,
    detect_drift,
};

fn default_config() -> DriftCheckConfig {
    DriftCheckConfig::default()
}

#[test]
fn detects_stable_distribution() {
    let reference: Vec<f64> = (0..200)
        .map(|i| (i as f64) * 0.01)
        .collect();

    let observed = reference.clone();

    let result = detect_drift(
        &reference,
        &observed,
        &default_config(),
    )
    .expect("identical distributions should be analyzed");

    assert_eq!(result.status, DriftStatus::Stable);
}

#[test]
fn detects_distribution_shift() {
    let reference: Vec<f64> = (0..200)
        .map(|i| (i as f64) * 0.01)
        .collect();

    let observed: Vec<f64> = reference
        .iter()
        .map(|value| value + 10.0)
        .collect();

    let result = detect_drift(
        &reference,
        &observed,
        &default_config(),
    )
    .expect("shifted distributions should be analyzed");

    assert_eq!(result.status, DriftStatus::DriftDetected);
}

#[test]
fn rejects_insufficient_samples() {
    let reference = vec![1.0, 2.0, 3.0];
    let observed = vec![1.1, 2.1, 3.1];

    let result = detect_drift(
        &reference,
        &observed,
        &default_config(),
    );

    assert!(result.is_err());
}

#[test]
fn handles_non_finite_observations() {
    let reference: Vec<f64> = (0..100)
        .map(|i| i as f64)
        .collect();

    let mut observed = reference.clone();
    observed[10] = f64::NAN;

    let result = detect_drift(
        &reference,
        &observed,
        &default_config(),
    );

    // The detector must not silently treat invalid input as valid data.
    if let Ok(report) = result {
        assert_ne!(report.status, DriftStatus::Stable);
    }
}

#[test]
fn detects_shift_in_both_directions() {
    let reference: Vec<f64> = (0..200)
        .map(|i| i as f64)
        .collect();

    let shifted_up: Vec<f64> = reference
        .iter()
        .map(|value| value + 100.0)
        .collect();

    let shifted_down: Vec<f64> = reference
        .iter()
        .map(|value| value - 100.0)
        .collect();

    let upward = detect_drift(
        &reference,
        &shifted_up,
        &default_config(),
    )
    .expect("upward shift should be analyzed");

    let downward = detect_drift(
        &reference,
        &shifted_down,
        &default_config(),
    )
    .expect("downward shift should be analyzed");

    assert_eq!(upward.status, DriftStatus::DriftDetected);
    assert_eq!(downward.status, DriftStatus::DriftDetected);
}
