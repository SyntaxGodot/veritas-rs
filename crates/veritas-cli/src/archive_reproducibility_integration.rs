//! Integration tests for VERITAS reproducibility components.
//!
//! These tests verify configuration and context behavior together.
//! They do not claim that arbitrary external algorithms, operating systems,
//! hardware, or floating-point implementations are bitwise deterministic.

#[cfg(test)]
mod tests {
    use crate::archive_canonical::canonical_serialize;
    use crate::archive_deterministic_context::DeterministicExecutionContext;
    use crate::archive_reproducibility::{
        ReproducibilityConfig,
        ReproducibilityDependency,
    };

    fn build_config() -> ReproducibilityConfig {
        let mut config = ReproducibilityConfig::strict(20261215);

        config.environment.insert(
            "platform".to_string(),
            "test-platform".to_string(),
        );

        config.environment.insert(
            "locale".to_string(),
            "C".to_string(),
        );

        config.execution_parameters.insert(
            "batch_size".to_string(),
            "64".to_string(),
        );

        config.execution_parameters.insert(
            "algorithm".to_string(),
            "deterministic-test-v1".to_string(),
        );

        config.add_dependency(ReproducibilityDependency {
            name: "serde".to_string(),
            version: "1.0.0".to_string(),
            source: Some("crates.io".to_string()),
        }).unwrap();

        config.add_dependency(ReproducibilityDependency {
            name: "sha2".to_string(),
            version: "0.10.0".to_string(),
            source: Some("crates.io".to_string()),
        }).unwrap();

        config
    }

    fn build_context() -> DeterministicExecutionContext {
        DeterministicExecutionContext::from_config(
            "integration-execution-001",
            "veritas-test-algorithm-v1",
            &build_config(),
        ).unwrap()
    }

    #[test]
    fn configuration_validates_before_context_creation() {
        let config = build_config();

        assert!(config.validate().is_ok());

        let context = DeterministicExecutionContext::from_config(
            "integration-execution-001",
            "veritas-test-algorithm-v1",
            &config,
        ).unwrap();

        assert!(context.validate().is_ok());
    }

    #[test]
    fn execution_context_preserves_random_seed() {
        let context = build_context();

        assert_eq!(context.random_seed, 20261215);
    }

    #[test]
    fn execution_context_preserves_environment_snapshot() {
        let context = build_context();

        assert_eq!(
            context.environment_value("platform"),
            Some("test-platform")
        );

        assert_eq!(
            context.environment_value("locale"),
            Some("C")
        );
    }

    #[test]
    fn execution_context_preserves_execution_parameters() {
        let context = build_context();

        assert_eq!(context.parameter("batch_size"), Some("64"));

        assert_eq!(
            context.parameter("algorithm"),
            Some("deterministic-test-v1")
        );
    }

    #[test]
    fn execution_context_preserves_dependency_versions() {
        let context = build_context();

        assert_eq!(
            context.dependency_version("serde"),
            Some("1.0.0")
        );

        assert_eq!(
            context.dependency_version("sha2"),
            Some("0.10.0")
        );
    }

    #[test]
    fn identical_configurations_produce_identical_contexts() {
        let first = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &build_config(),
        ).unwrap();

        let second = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &build_config(),
        ).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn changed_seed_changes_execution_context() {
        let first = build_config();

        let mut second = build_config();
        second.random_seed = Some(20261216);

        let first_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &first,
        ).unwrap();

        let second_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &second,
        ).unwrap();

        assert_ne!(first_context, second_context);
    }

    #[test]
    fn changed_environment_changes_execution_context() {
        let first = build_config();

        let mut second = build_config();
        second.environment.insert(
            "platform".to_string(),
            "different-platform".to_string(),
        );

        let first_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &first,
        ).unwrap();

        let second_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &second,
        ).unwrap();

        assert_ne!(first_context, second_context);
    }

    #[test]
    fn canonical_configuration_serialization_is_stable() {
        let first = serde_json::to_value(build_config()).unwrap();
        let second = serde_json::to_value(build_config()).unwrap();

        let first_bytes = canonical_serialize(&first).unwrap();
        let second_bytes = canonical_serialize(&second).unwrap();

        assert_eq!(first_bytes, second_bytes);
    }

    #[test]
    fn canonical_context_serialization_is_stable() {
        let first = serde_json::to_value(build_context()).unwrap();
        let second = serde_json::to_value(build_context()).unwrap();

        let first_bytes = canonical_serialize(&first).unwrap();
        let second_bytes = canonical_serialize(&second).unwrap();

        assert_eq!(first_bytes, second_bytes);
    }

    #[test]
    fn dependency_insertion_order_does_not_change_context() {
        let mut first = ReproducibilityConfig::strict(42);
        first.add_dependency(ReproducibilityDependency {
            name: "serde".to_string(),
            version: "1.0.0".to_string(),
            source: None,
        }).unwrap();
        first.add_dependency(ReproducibilityDependency {
            name: "sha2".to_string(),
            version: "0.10.0".to_string(),
            source: None,
        }).unwrap();

        let mut second = ReproducibilityConfig::strict(42);
        second.add_dependency(ReproducibilityDependency {
            name: "sha2".to_string(),
            version: "0.10.0".to_string(),
            source: None,
        }).unwrap();
        second.add_dependency(ReproducibilityDependency {
            name: "serde".to_string(),
            version: "1.0.0".to_string(),
            source: None,
        }).unwrap();

        let first_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &first,
        ).unwrap();

        let second_context = DeterministicExecutionContext::from_config(
            "same-execution",
            "algorithm-v1",
            &second,
        ).unwrap();

        assert_eq!(first_context, second_context);
    }

    #[test]
    fn context_json_round_trip_preserves_all_fields() {
        let context = build_context();

        let serialized = serde_json::to_vec(&context).unwrap();

        let restored: DeterministicExecutionContext =
            serde_json::from_slice(&serialized).unwrap();

        assert_eq!(context, restored);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn configuration_fingerprint_is_preserved_in_context() {
        let config = build_config();

        let context = DeterministicExecutionContext::from_config(
            "fingerprint-execution",
            "algorithm-v1",
            &config,
        ).unwrap();

        let fingerprint = "a".repeat(64);

        let context = context
            .with_configuration_fingerprint(fingerprint.clone())
            .unwrap();

        assert_eq!(
            context.configuration_fingerprint,
            Some(fingerprint)
        );

        assert!(context.validate().is_ok());
    }

    #[test]
    fn invalid_strict_configuration_cannot_create_context() {
        let mut config = build_config();
        config.random_seed = None;

        let result = DeterministicExecutionContext::from_config(
            "invalid-execution",
            "algorithm-v1",
            &config,
        );

        assert!(result.is_err());
    }
}
