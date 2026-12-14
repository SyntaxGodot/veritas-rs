
use veritas_reproducibility::{
    EnvironmentFingerprint,
    EnvironmentMetadata,
    EnvironmentMismatch,
    compare_environments,
};

fn create_environment() -> EnvironmentMetadata {
    let mut metadata =
        EnvironmentMetadata::new("linux", "x86_64", "0.1.0");

    metadata.target_triple =
        Some("x86_64-unknown-linux-gnu".to_owned());
    metadata.rustc_version = Some("rustc 1.85.0".to_owned());
    metadata.cpu_model = Some("Generic CPU".to_owned());
    metadata.runtime_name = Some("native".to_owned());
    metadata.runtime_version = Some("1.0".to_owned());
    metadata.dependency_fingerprint = Some("dependencies-001".to_owned());
    metadata.configuration_fingerprint = Some("configuration-001".to_owned());
    metadata.random_seed = Some(42);
    metadata.deterministic_execution = Some(true);

    metadata
}

#[test]
fn environment_metadata_survives_json_roundtrip() {
    let original = create_environment();

    let serialized =
        serde_json::to_string(&original).expect("serialization should succeed");

    let restored: EnvironmentMetadata =
        serde_json::from_str(&serialized).expect("deserialization should succeed");

    assert_eq!(original, restored);
}

#[test]
fn environment_fingerprint_survives_json_roundtrip() {
    let metadata = create_environment();

    let fingerprint =
        EnvironmentFingerprint::compute(&metadata)
            .expect("fingerprinting should succeed");

    let serialized =
        serde_json::to_string(&fingerprint).expect("serialization should succeed");

    let restored: EnvironmentFingerprint =
        serde_json::from_str(&serialized)
            .expect("deserialization should succeed");

    assert_eq!(fingerprint, restored);
}

#[test]
fn same_environment_produces_compatible_report() {
    let reference = create_environment();
    let observed = create_environment();

    let report =
        compare_environments(&reference, &observed)
            .expect("comparison should succeed");

    assert!(report.compatible);
    assert!(report.mismatches.is_empty());
}

#[test]
fn multiple_environment_differences_are_reported() {
    let reference = create_environment();
    let mut observed = create_environment();

    observed.architecture = "aarch64".to_owned();
    observed.rustc_version = Some("rustc 1.86.0".to_owned());
    observed.random_seed = Some(123);

    let report =
        compare_environments(&reference, &observed)
            .expect("comparison should succeed");

    assert!(!report.compatible);
    assert_eq!(report.mismatches.len(), 3);

    assert!(
        report.mismatches.contains(
            &EnvironmentMismatch::Architecture
        )
    );

    assert!(
        report.mismatches.contains(
            &EnvironmentMismatch::RustcVersion
        )
    );

    assert!(
        report.mismatches.contains(
            &EnvironmentMismatch::RandomSeed
        )
    );
}

#[test]
fn unknown_determinism_setting_is_not_equal_to_enabled() {
    let reference = create_environment();
    let mut observed = create_environment();

    observed.deterministic_execution = None;

    let report =
        compare_environments(&reference, &observed)
            .expect("comparison should succeed");

    assert!(
        report.mismatches.contains(
            &EnvironmentMismatch::DeterministicExecution
        )
    );
}

#[test]
fn invalid_metadata_is_rejected_before_fingerprinting() {
    let mut metadata = create_environment();
    metadata.veritas_version.clear();

    assert!(EnvironmentFingerprint::compute(&metadata).is_err());
}

#[test]
fn fingerprints_change_when_configuration_changes() {
    let original = create_environment();
    let mut modified = create_environment();

    modified.configuration_fingerprint =
        Some("configuration-002".to_owned());

    let original_fingerprint =
        EnvironmentFingerprint::compute(&original).unwrap();

    let modified_fingerprint =
        EnvironmentFingerprint::compute(&modified).unwrap();

    assert_ne!(
        original_fingerprint.digest_hex,
        modified_fingerprint.digest_hex
    );
}
