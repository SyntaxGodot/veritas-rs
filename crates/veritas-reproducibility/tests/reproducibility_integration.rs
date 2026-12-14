
use veritas_reproducibility::{
    EnvironmentMetadata,
    compare_environments,
};

fn test_environment() -> EnvironmentMetadata {
    EnvironmentMetadata {
        schema_version: 1,
        os: "linux".to_string(),
        architecture: "x86_64".to_string(),
        target_triple: Some("x86_64-unknown-linux-gnu".to_string()),
        rustc_version: "1.85.0".to_string(),
        veritas_version: "0.1.0".to_string(),
        cpu_model: Some("Test CPU".to_string()),
        runtime_name: Some("Rust".to_string()),
        runtime_version: Some("1.85.0".to_string()),
        dependency_fingerprint: "dependency-hash".to_string(),
        configuration_fingerprint: "configuration-hash".to_string(),
        random_seed: Some(42),
        deterministic_execution: Some(true),
    }
}

#[test]
fn identical_environments_are_compatible() {
    let first = test_environment();
    let second = test_environment();

    let report = compare_environments(&first, &second);

    assert!(
        report.is_compatible(),
        "identical environments should be compatible"
    );
}

#[test]
fn detects_operating_system_mismatch() {
    let first = test_environment();

    let mut second = test_environment();
    second.os = "windows".to_string();

    let report = compare_environments(&first, &second);

    assert!(!report.is_compatible());
}

#[test]
fn detects_dependency_changes() {
    let first = test_environment();

    let mut second = test_environment();
    second.dependency_fingerprint = "different-dependencies".to_string();

    let report = compare_environments(&first, &second);

    assert!(!report.is_compatible());
}

#[test]
fn detects_configuration_changes() {
    let first = test_environment();

    let mut second = test_environment();
    second.configuration_fingerprint = "different-configuration".to_string();

    let report = compare_environments(&first, &second);

    assert!(!report.is_compatible());
}

#[test]
fn environment_fingerprint_is_deterministic() {
    let first = test_environment();
    let second = test_environment();

    let first_fingerprint = first.fingerprint();
    let second_fingerprint = second.fingerprint();

    assert_eq!(first_fingerprint, second_fingerprint);
}

#[test]
fn detects_random_seed_changes() {
    let first = test_environment();

    let mut second = test_environment();
    second.random_seed = Some(12345);

    let report = compare_environments(&first, &second);

    assert!(!report.is_compatible());
}
