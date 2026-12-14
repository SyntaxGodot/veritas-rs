
use veritas_metamorphic::{
    MetamorphicCheckConfig,
    MetamorphicRelation,
    check_metamorphic_relation,
};

fn config() -> MetamorphicCheckConfig {
    MetamorphicCheckConfig::default()
}

#[test]
fn verifies_invariant_relation() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [1.0, 2.0, 3.0];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::Invariant,
        &config(),
    )
    .unwrap();

    assert!(result.passed);
}

#[test]
fn detects_invariant_violation() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [1.0, 2.5, 3.0];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::Invariant,
        &config(),
    )
    .unwrap();

    assert!(!result.passed);
}

#[test]
fn verifies_scale_equivariance() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [2.0, 4.0, 6.0];

    let relation = MetamorphicRelation::Equivariant {
        scale: 2.0,
        offset: 0.0,
    };

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &relation,
        &config(),
    )
    .unwrap();

    assert!(result.passed);
}

#[test]
fn verifies_offset_equivariance() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [4.0, 5.0, 6.0];

    let relation = MetamorphicRelation::Equivariant {
        scale: 1.0,
        offset: 3.0,
    };

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &relation,
        &config(),
    )
    .unwrap();

    assert!(result.passed);
}

#[test]
fn verifies_approximate_equality() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [1.0000001, 2.0000001, 3.0000001];

    let relation = MetamorphicRelation::ApproximateEquality;

    let mut settings = config();
    settings.absolute_tolerance = 1.0e-5;
    settings.relative_tolerance = 1.0e-5;

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &relation,
        &settings,
    )
    .unwrap();

    assert!(result.passed);
}

#[test]
fn verifies_monotonic_increasing_relation() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [2.0, 3.0, 4.0];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::MonotonicIncreasing,
        &config(),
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
        &config(),
    )
    .unwrap();

    assert!(!result.passed);
}

#[test]
fn verifies_monotonic_decreasing_relation() {
    let original = [1.0, 2.0, 3.0];
    let transformed = [3.0, 2.0, 1.0];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::MonotonicDecreasing,
        &config(),
    )
    .unwrap();

    assert!(result.passed);
}

#[test]
fn rejects_mismatched_output_lengths() {
    let original = [1.0, 2.0];
    let transformed = [1.0, 2.0, 3.0];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::Invariant,
        &config(),
    );

    assert!(result.is_err());
}

#[test]
fn rejects_non_finite_outputs() {
    let original = [1.0, 2.0];
    let transformed = [1.0, f64::NAN];

    let result = check_metamorphic_relation(
        &original,
        &transformed,
        &MetamorphicRelation::Invariant,
        &config(),
    );

    assert!(result.is_err());
}
