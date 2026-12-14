use std::collections::BTreeSet;

use veritas_core::{
    ConfiguredPipelineError,
    ConfiguredVerificationPipeline,
    PipelineConfig,
    ReliabilityDimension,
    VerificationResult,
    VerificationStatus,
};

fn result(
    dimension: ReliabilityDimension,
    status: VerificationStatus,
) -> VerificationResult {
    VerificationResult::new(
        dimension,
        status,
        "Integration test result".to_string(),
    )
}

fn config_with_dimensions(
    dimensions: &[ReliabilityDimension],
    max_results: usize,
    fail_fast: bool,
) -> PipelineConfig {
    PipelineConfig {
        enabled_dimensions: dimensions.iter().copied().collect::<BTreeSet<_>>(),
        max_results,
        fail_fast,
    }
}

#[test]
fn rejects_disabled_dimension() {
    let config = config_with_dimensions(
        &[ReliabilityDimension::DataIntegrity],
        2,
        false,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-001",
        config,
    )
    .expect("configuration should be valid");

    let error = pipeline.add_result(result(
        ReliabilityDimension::GradientIntegrity,
        VerificationStatus::Passed,
    ));

    assert!(matches!(
        error,
        Err(ConfiguredPipelineError::DisabledDimension(
            ReliabilityDimension::GradientIntegrity
        ))
    ));
}

#[test]
fn accepts_enabled_dimension() {
    let config = config_with_dimensions(
        &[ReliabilityDimension::DataIntegrity],
        2,
        false,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-002",
        config,
    )
    .expect("configuration should be valid");

    pipeline
        .add_result(result(
            ReliabilityDimension::DataIntegrity,
            VerificationStatus::Passed,
        ))
        .expect("enabled dimension should be accepted");

    assert_eq!(pipeline.result_count(), 1);
}

#[test]
fn enforces_maximum_result_count() {
    let config = config_with_dimensions(
        &[
            ReliabilityDimension::DataIntegrity,
            ReliabilityDimension::GradientIntegrity,
        ],
        1,
        false,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-003",
        config,
    )
    .expect("configuration should be valid");

    pipeline
        .add_result(result(
            ReliabilityDimension::DataIntegrity,
            VerificationStatus::Passed,
        ))
        .expect("first result should be accepted");

    let error = pipeline.add_result(result(
        ReliabilityDimension::GradientIntegrity,
        VerificationStatus::Passed,
    ));

    assert!(matches!(
        error,
        Err(ConfiguredPipelineError::MaximumResultsReached)
    ));
}

#[test]
fn fail_fast_stops_after_failure() {
    let config = config_with_dimensions(
        &[
            ReliabilityDimension::DataIntegrity,
            ReliabilityDimension::GradientIntegrity,
        ],
        2,
        true,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-004",
        config,
    )
    .expect("configuration should be valid");

    pipeline
        .add_result(result(
            ReliabilityDimension::DataIntegrity,
            VerificationStatus::Failed,
        ))
        .expect("failure itself should be recorded");

    assert!(pipeline.is_halted());

    let error = pipeline.add_result(result(
        ReliabilityDimension::GradientIntegrity,
        VerificationStatus::Passed,
    ));

    assert!(matches!(
        error,
        Err(ConfiguredPipelineError::HaltedAfterFailure)
    ));

    assert_eq!(pipeline.result_count(), 1);
}

#[test]
fn fail_fast_disabled_allows_later_results() {
    let config = config_with_dimensions(
        &[
            ReliabilityDimension::DataIntegrity,
            ReliabilityDimension::GradientIntegrity,
        ],
        2,
        false,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-005",
        config,
    )
    .expect("configuration should be valid");

    pipeline
        .add_result(result(
            ReliabilityDimension::DataIntegrity,
            VerificationStatus::Failed,
        ))
        .expect("first result should be recorded");

    assert!(!pipeline.is_halted());

    pipeline
        .add_result(result(
            ReliabilityDimension::GradientIntegrity,
            VerificationStatus::Passed,
        ))
        .expect("second result should be accepted");

    assert_eq!(pipeline.result_count(), 2);
}

#[test]
fn builds_report_after_successful_verification() {
    let config = config_with_dimensions(
        &[ReliabilityDimension::DataIntegrity],
        1,
        false,
    );

    let mut pipeline = ConfiguredVerificationPipeline::new(
        "experiment-006",
        config,
    )
    .expect("configuration should be valid");

    pipeline
        .add_result(result(
            ReliabilityDimension::DataIntegrity,
            VerificationStatus::Passed,
        ))
        .expect("result should be accepted");

    let report = pipeline.build()
        .expect("report should be valid");

    assert_eq!(report.status, VerificationStatus::Passed);
}
