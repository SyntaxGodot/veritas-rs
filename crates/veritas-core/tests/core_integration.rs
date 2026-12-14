use std::collections::BTreeMap;

use veritas_core::{
    FindingSeverity,
    ReliabilityDimension,
    ReliabilityReport,
    VerificationConfig,
    VerificationFinding,
    VerificationResult,
    VerificationStatus,
};

#[test]
fn verification_config_round_trips_through_json() {
    let config = VerificationConfig::default();

    let serialized =
        serde_json::to_string(&config).expect("configuration should serialize");

    let restored: VerificationConfig =
        serde_json::from_str(&serialized).expect("configuration should deserialize");

    assert_eq!(config, restored);
    assert!(restored.validate().is_ok());
}

#[test]
fn reliability_report_round_trips_through_json() {
    let mut report = ReliabilityReport::new("integration-run-001");

    let mut result =
        VerificationResult::new(ReliabilityDimension::DataIntegrity);

    result.status = VerificationStatus::Warning;
    result.checks_performed = 2;
    result.checks_passed = 1;
    result.checks_failed = 1;

    result.findings.push(VerificationFinding {
        code: "DATA_DUPLICATE".to_owned(),
        dimension: ReliabilityDimension::DataIntegrity,
        severity: FindingSeverity::Medium,
        message: "Duplicate records detected".to_owned(),
        evidence: BTreeMap::new(),
        recommendation: Some(
            "Inspect duplicate records before training".to_owned(),
        ),
    });

    report.add_result(result);

    let serialized =
        serde_json::to_string_pretty(&report).expect("report should serialize");

    let restored: ReliabilityReport =
        serde_json::from_str(&serialized).expect("report should deserialize");

    assert_eq!(report, restored);
}

#[test]
fn report_aggregates_multiple_dimensions() {
    let mut report = ReliabilityReport::new("integration-run-002");

    let mut data_result =
        VerificationResult::new(ReliabilityDimension::DataIntegrity);
    data_result.status = VerificationStatus::Passed;
    data_result.checks_performed = 3;
    data_result.checks_passed = 3;

    let mut numerical_result =
        VerificationResult::new(ReliabilityDimension::NumericalReliability);
    numerical_result.status = VerificationStatus::Failed;
    numerical_result.checks_performed = 2;
    numerical_result.checks_failed = 2;

    report.add_result(data_result);
    report.add_result(numerical_result);

    report.recalculate_status();

    assert_eq!(report.results.len(), 2);
    assert_eq!(report.status, VerificationStatus::Failed);
}

#[test]
fn default_configuration_enables_all_reliability_dimensions() {
    let config = VerificationConfig::default();

    let expected_dimensions = [
        ReliabilityDimension::GradientIntegrity,
        ReliabilityDimension::DataIntegrity,
        ReliabilityDimension::NumericalReliability,
        ReliabilityDimension::Reproducibility,
        ReliabilityDimension::BehavioralMonitoring,
        ReliabilityDimension::ArtifactIntegrity,
    ];

    for dimension in expected_dimensions {
        assert!(
            config.is_enabled(dimension),
            "Expected {dimension:?} to be enabled by default"
        );
    }
}

#[test]
fn report_preserves_run_identifier() {
    let report = ReliabilityReport::new("research-experiment-2027");

    assert_eq!(report.run_id, "research-experiment-2027");
}