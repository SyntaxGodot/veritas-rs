
use serde::{Serialize, de::DeserializeOwned};

use veritas_core::{
    Experiment,
    ExperimentState,
    IdentifierKind,
    Provenance,
    ResourceLimits,
    ResourceUsage,
    ResourceViolation,
    VeritasId,
};

/// Tests a JSON serialization roundtrip.
fn assert_json_roundtrip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let json = serde_json::to_string(value)
        .expect("serialization should succeed");

    let restored: T = serde_json::from_str(&json)
        .expect("deserialization should succeed");

    assert_eq!(*value, restored);
}

#[test]
fn experiment_roundtrip_preserves_created_state() {
    let experiment = Experiment::new(
        "exp_001",
        "Gradient verification",
        1_800_000_000_000,
    )
    .unwrap();

    assert_json_roundtrip(&experiment);
}

#[test]
fn experiment_roundtrip_preserves_completed_state() {
    let mut experiment = Experiment::new(
        "exp_002",
        "Numerical stability study",
        1_800_000_000_000,
    )
    .unwrap();

    experiment.start(1_800_000_000_100).unwrap();
    experiment.complete(1_800_000_000_500).unwrap();

    assert_eq!(experiment.state, ExperimentState::Completed);
    assert_json_roundtrip(&experiment);
}

#[test]
fn experiment_roundtrip_preserves_failed_state() {
    let mut experiment = Experiment::new(
        "exp_003",
        "Data integrity study",
        1_800_000_000_000,
    )
    .unwrap();

    experiment.start(1_800_000_000_100).unwrap();
    experiment
        .fail(1_800_000_000_200, "Invalid dataset")
        .unwrap();

    assert_eq!(experiment.state, ExperimentState::Failed);
    assert_json_roundtrip(&experiment);
}

#[test]
fn identifier_roundtrip_preserves_category() {
    let identifier = VeritasId::new(
        IdentifierKind::Verification,
        "ver_001",
    )
    .unwrap();

    assert_json_roundtrip(&identifier);
}

#[test]
fn provenance_roundtrip_preserves_metadata() {
    let provenance = Provenance::new(
        "VERITAS-RS",
        "Reliability experiment",
        "0.1.0",
        1_800_000_000_000,
    )
    .unwrap()
    .with_repository("https://github.com/SyntaxGodot/veritas-rs")
    .unwrap()
    .with_source_revision("abc123")
    .unwrap()
    .with_environment("rust-stable")
    .unwrap()
    .with_dataset("benchmark-v1")
    .unwrap();

    assert_json_roundtrip(&provenance);
}

#[test]
fn resource_limits_roundtrip_preserves_configuration() {
    let limits = ResourceLimits {
        max_execution_time_ms: 60_000,
        max_memory_bytes: Some(1_073_741_824),
        max_cpu_time_ms: Some(30_000),
        max_worker_threads: 8,
        max_records: Some(100_000),
    };

    assert_json_roundtrip(&limits);
}

#[test]
fn resource_usage_roundtrip_preserves_measurements() {
    let usage = ResourceUsage {
        elapsed_time_ms: 1500,
        cpu_time_ms: Some(1200),
        peak_memory_bytes: Some(64_000_000),
        worker_threads: 4,
        records_processed: 5000,
    };

    assert_json_roundtrip(&usage);
}

#[test]
fn resource_violation_roundtrip_preserves_variant() {
    let violation = ResourceViolation::MemoryExceeded {
        observed_bytes: 2048,
        limit_bytes: 1024,
    };

    assert_json_roundtrip(&violation);
}

#[test]
fn resource_violations_roundtrip_preserve_multiple_events() {
    let violations = vec![
        ResourceViolation::ExecutionTimeExceeded {
            observed_ms: 2000,
            limit_ms: 1000,
        },
        ResourceViolation::RecordsExceeded {
            observed: 200,
            limit: 100,
        },
    ];

    assert_json_roundtrip(&violations);
}

#[test]
fn experiment_json_contains_expected_fields() {
    let experiment = Experiment::new(
        "exp_004",
        "Serialization test",
        1_800_000_000_000,
    )
    .unwrap();

    let json = serde_json::to_value(&experiment).unwrap();

    assert_eq!(json["id"], "exp_004");
    assert_eq!(json["name"], "Serialization test");
    assert_eq!(json["state"], "Created");
    assert!(json["started_at_unix_ms"].is_null());
}

#[test]
fn optional_resource_measurements_are_preserved() {
    let usage = ResourceUsage {
        elapsed_time_ms: 500,
        cpu_time_ms: None,
        peak_memory_bytes: None,
        worker_threads: 2,
        records_processed: 100,
    };

    let json = serde_json::to_string(&usage).unwrap();
    let restored: ResourceUsage =
        serde_json::from_str(&json).unwrap();

    assert_eq!(restored.cpu_time_ms, None);
    assert_eq!(restored.peak_memory_bytes, None);
    assert_eq!(usage, restored);
}
