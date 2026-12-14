use veritas_core::{
    ReliabilityDimension,
    VerificationPipeline,
    VerificationResult,
    VerificationStatus,
    aggregate_status,
};

fn passing_result(
    dimension: ReliabilityDimension,
) -> VerificationResult {
    VerificationResult::new(
        dimension,
        VerificationStatus::Passed,
        "Verification passed".to_string(),
    )
}

fn failing_result(
    dimension: ReliabilityDimension,
) -> VerificationResult {
    VerificationResult::new(
        dimension,
        VerificationStatus::Failed,
        "Verification failed".to_string(),
    )
}

#[test]
fn pipeline_rejects_empty_experiment_identifier() {
    assert!(VerificationPipeline::new("").is_err());
}

#[test]
fn pipeline_starts_empty() {
    let pipeline = VerificationPipeline::new("experiment-001")
        .expect("valid experiment identifier");

    assert_eq!(pipeline.result_count(), 0);
}

#[test]
fn pipeline_accepts_first_dimension() {
    let mut pipeline = VerificationPipeline::new("experiment-002")
        .expect("valid experiment identifier");

    pipeline
        .add_result(passing_result(
            ReliabilityDimension::DataIntegrity,
        ))
        .expect("first result should be accepted");

    assert_eq!(pipeline.result_count(), 1);
}

#[test]
fn pipeline_rejects_duplicate_dimensions() {
    let mut pipeline = VerificationPipeline::new("experiment-003")
        .expect("valid experiment identifier");

    pipeline
        .add_result(passing_result(
            ReliabilityDimension::DataIntegrity,
        ))
        .expect("first result should be accepted");

    let duplicate = pipeline.add_result(passing_result(
        ReliabilityDimension::DataIntegrity,
    ));

    assert!(duplicate.is_err());
    assert_eq!(pipeline.result_count(), 1);
}

#[test]
fn pipeline_builds_successful_report() {
    let mut pipeline = VerificationPipeline::new("experiment-004")
        .expect("valid experiment identifier");

    pipeline
        .add_result(passing_result(
            ReliabilityDimension::DataIntegrity,
        ))
        .expect("data result");

    pipeline
        .add_result(passing_result(
            ReliabilityDimension::NumericalReliability,
        ))
        .expect("numerical result");

    let report = pipeline.build()
        .expect("report should be valid");

    assert_eq!(report.status, VerificationStatus::Passed);
}

#[test]
fn pipeline_builds_failed_report() {
    let mut pipeline = VerificationPipeline::new("experiment-005")
        .expect("valid experiment identifier");

    pipeline
        .add_result(failing_result(
            ReliabilityDimension::GradientIntegrity,
        ))
        .expect("gradient result");

    let report = pipeline.build()
        .expect("report should be valid");

    assert_eq!(report.status, VerificationStatus::Failed);
}

#[test]
fn aggregation_gives_failure_highest_priority() {
    let statuses = [
        VerificationStatus::Passed,
        VerificationStatus::Warning,
        VerificationStatus::Failed,
    ];

    assert_eq!(
        aggregate_status(&statuses),
        VerificationStatus::Failed,
    );
}

#[test]
fn aggregation_returns_warning_when_no_failure_exists() {
    let statuses = [
        VerificationStatus::Passed,
        VerificationStatus::Warning,
    ];

    assert_eq!(
        aggregate_status(&statuses),
        VerificationStatus::Warning,
    );
}

#[test]
fn aggregation_handles_empty_results() {
    assert_eq!(
        aggregate_status(&[]),
        VerificationStatus::NotRun,
    );
}
