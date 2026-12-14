
use veritas_core::{
    ReliabilityDimension,
    ReliabilityReport,
    VerificationFinding,
    VerificationResult,
    VerificationStatus,
};

fn passing_result(dimension: ReliabilityDimension) -> VerificationResult {
    VerificationResult::new(
        dimension,
        VerificationStatus::Passed,
        "Verification completed successfully".to_string(),
    )
}

fn failing_result(dimension: ReliabilityDimension) -> VerificationResult {
    VerificationResult::new(
        dimension,
        VerificationStatus::Failed,
        "Verification detected a failure".to_string(),
    )
}

#[test]
fn report_accepts_successful_results() {
    let mut report = ReliabilityReport::new("experiment-001".to_string());

    report.add_result(passing_result(
        ReliabilityDimension::DataIntegrity,
    ));

    assert!(report.validate().is_ok());
}

#[test]
fn report_detects_failed_verification() {
    let mut report = ReliabilityReport::new("experiment-002".to_string());

    report.add_result(failing_result(
        ReliabilityDimension::GradientIntegrity,
    ));

    report.recalculate_status();

    assert_eq!(report.status, VerificationStatus::Failed);
}

#[test]
fn report_can_aggregate_multiple_dimensions() {
    let mut report = ReliabilityReport::new("experiment-003".to_string());

    report.add_result(passing_result(
        ReliabilityDimension::DataIntegrity,
    ));

    report.add_result(passing_result(
        ReliabilityDimension::NumericalReliability,
    ));

    report.add_result(passing_result(
        ReliabilityDimension::Reproducibility,
    ));

    assert!(report.validate().is_ok());
}

#[test]
fn report_rejects_duplicate_dimensions() {
    let mut report = ReliabilityReport::new("experiment-004".to_string());

    report.add_result(passing_result(
        ReliabilityDimension::DataIntegrity,
    ));

    report.add_result(passing_result(
        ReliabilityDimension::DataIntegrity,
    ));

    assert!(report.validate().is_err());
}

#[test]
fn report_preserves_findings() {
    let finding = VerificationFinding::new(
        ReliabilityDimension::ArtifactIntegrity,
        "Artifact fingerprint mismatch".to_string(),
    );

    assert_eq!(
        finding.dimension,
        ReliabilityDimension::ArtifactIntegrity,
    );
}
