
use veritas_core::{
    ReliabilityDimension,
    ReliabilityReport,
    VerificationResult,
    VerificationStatus,
    aggregate_status,
    validate_report,
    validate_result,
};

fn passing_result(dimension: ReliabilityDimension) -> VerificationResult {
    let mut result = VerificationResult::new(dimension);

    result.status = VerificationStatus::Passed;
    result.checks_performed = 10;
    result.checks_passed = 10;
    result.checks_failed = 0;
    result.metric = Some(0.95);

    result
}

fn failing_result(dimension: ReliabilityDimension) -> VerificationResult {
    let mut result = VerificationResult::new(dimension);

    result.status = VerificationStatus::Failed;
    result.checks_performed = 10;
    result.checks_passed = 7;
    result.checks_failed = 3;

    result
}

#[test]
fn accepts_valid_verification_result() {
    let result =
        passing_result(ReliabilityDimension::GradientIntegrity);

    assert!(validate_result(&result).is_ok());
}

#[test]
fn rejects_inconsistent_counters() {
    let mut result =
        passing_result(ReliabilityDimension::GradientIntegrity);

    result.checks_performed = 10;
    result.checks_passed = 8;
    result.checks_failed = 1;

    assert!(validate_result(&result).is_err());
}

#[test]
fn rejects_non_finite_metrics() {
    let mut result =
        passing_result(ReliabilityDimension::NumericalReliability);

    result.metric = Some(f64::NAN);

    assert!(validate_result(&result).is_err());
}

#[test]
fn accepts_failed_result_with_failed_checks() {
    let result =
        failing_result(ReliabilityDimension::GradientIntegrity);

    assert!(validate_result(&result).is_ok());
}

#[test]
fn aggregates_failed_status_correctly() {
    let results = vec![
        passing_result(ReliabilityDimension::GradientIntegrity),
        failing_result(ReliabilityDimension::NumericalReliability),
    ];

    assert_eq!(
        aggregate_status(&results),
        VerificationStatus::Failed
    );
}

#[test]
fn aggregates_warning_status_correctly() {
    let mut warning =
        passing_result(ReliabilityDimension::DataIntegrity);

    warning.status = VerificationStatus::Warning;

    let results = vec![
        passing_result(ReliabilityDimension::GradientIntegrity),
        warning,
    ];

    assert_eq!(
        aggregate_status(&results),
        VerificationStatus::Warning
    );
}

#[test]
fn empty_result_collection_is_skipped() {
    let results: Vec<VerificationResult> = Vec::new();

    assert_eq!(
        aggregate_status(&results),
        VerificationStatus::Skipped
    );
}

#[test]
fn validates_complete_reliability_report() {
    let mut report = ReliabilityReport::new("integration-test-001");

    report.add_result(
        passing_result(ReliabilityDimension::GradientIntegrity),
    );

    report.add_result(
        passing_result(ReliabilityDimension::NumericalReliability),
    );

    report.recalculate_status();

    assert!(validate_report(&report).is_ok());
    assert_eq!(report.status, VerificationStatus::Passed);
}

#[test]
fn rejects_report_with_incorrect_aggregated_status() {
    let mut report = ReliabilityReport::new("integration-test-002");

    report.add_result(
        failing_result(ReliabilityDimension::GradientIntegrity),
    );

    // Deliberately leave the report status inconsistent.
    report.status = VerificationStatus::Passed;

    assert!(validate_report(&report).is_err());
}

#[test]
fn rejects_empty_report_identifier() {
    let mut report = ReliabilityReport::new("");

    report.add_result(
        passing_result(ReliabilityDimension::GradientIntegrity),
    );

    report.recalculate_status();

    assert!(validate_report(&report).is_err());
}

#[test]
fn detects_duplicate_dimensions_in_report() {
    let mut report = ReliabilityReport::new("integration-test-003");

    report.add_result(
        passing_result(ReliabilityDimension::GradientIntegrity),
    );

    report.add_result(
        passing_result(ReliabilityDimension::GradientIntegrity),
    );

    report.recalculate_status();

    assert!(validate_report(&report).is_err());
}
