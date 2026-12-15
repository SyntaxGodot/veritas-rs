//! Deterministic execution context for VERITAS archive operations.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::archive_reproducibility::{
    ReproducibilityConfig,
    ReproducibilityError,
};

pub const EXECUTION_CONTEXT_SCHEMA_VERSION: u32 = 1;

/// Immutable description of the inputs controlling an execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicExecutionContext {
    pub schema_version: u32,
    pub execution_id: String,
    pub random_seed: u64,
    pub algorithm_version: String,
    pub environment_snapshot: BTreeMap<String, String>,
    pub execution_parameters: BTreeMap<String, String>,
    pub dependency_versions: BTreeMap<String, String>,
    pub configuration_fingerprint: Option<String>,
}

impl DeterministicExecutionContext {
    /// Builds an execution context from a validated reproducibility config.
    ///
    /// This constructor does not inspect the host environment or initialize
    /// a random-number generator. All environment values must be supplied
    /// explicitly by the caller.
    pub fn from_config(
        execution_id: impl Into<String>,
        algorithm_version: impl Into<String>,
        config: &ReproducibilityConfig,
    ) -> Result<Self, DeterministicContextError> {
        config.validate()?;

        let execution_id = execution_id.into();
        let algorithm_version = algorithm_version.into();

        if execution_id.trim().is_empty() {
            return Err(DeterministicContextError::EmptyExecutionId);
        }

        if algorithm_version.trim().is_empty() {
            return Err(DeterministicContextError::EmptyAlgorithmVersion);
        }

        let random_seed = config
            .random_seed
            .ok_or(DeterministicContextError::MissingRandomSeed)?;

        let dependency_versions = config
            .dependencies
            .iter()
            .map(|dependency| {
                (
                    dependency.name.clone(),
                    dependency.version.clone(),
                )
            })
            .collect();

        Ok(Self {
            schema_version: EXECUTION_CONTEXT_SCHEMA_VERSION,
            execution_id,
            random_seed,
            algorithm_version,
            environment_snapshot: config.environment.clone(),
            execution_parameters: config.execution_parameters.clone(),
            dependency_versions,
            configuration_fingerprint: None,
        })
    }

    /// Adds a previously computed configuration fingerprint.
    ///
    /// The caller is responsible for computing this fingerprint from a
    /// canonical representation of the validated configuration.
    pub fn with_configuration_fingerprint(
        mut self,
        fingerprint: impl Into<String>,
    ) -> Result<Self, DeterministicContextError> {
        let fingerprint = fingerprint.into();

        if !is_sha256_hex(&fingerprint) {
            return Err(
                DeterministicContextError::InvalidConfigurationFingerprint,
            );
        }

        self.configuration_fingerprint = Some(fingerprint);
        Ok(self)
    }

    /// Validates the context's structural invariants.
    pub fn validate(&self) -> Result<(), DeterministicContextError> {
        if self.schema_version != EXECUTION_CONTEXT_SCHEMA_VERSION {
            return Err(
                DeterministicContextError::UnsupportedSchemaVersion(
                    self.schema_version,
                ),
            );
        }

        if self.execution_id.trim().is_empty() {
            return Err(DeterministicContextError::EmptyExecutionId);
        }

        if self.algorithm_version.trim().is_empty() {
            return Err(DeterministicContextError::EmptyAlgorithmVersion);
        }

        if let Some(fingerprint) = &self.configuration_fingerprint {
            if !is_sha256_hex(fingerprint) {
                return Err(
                    DeterministicContextError::InvalidConfigurationFingerprint,
                );
            }
        }

        for (key, value) in &self.environment_snapshot {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(
                    DeterministicContextError::InvalidEnvironmentEntry,
                );
            }
        }

        for (key, value) in &self.execution_parameters {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(
                    DeterministicContextError::InvalidExecutionParameter,
                );
            }
        }

        for (name, version) in &self.dependency_versions {
            if name.trim().is_empty() || version.trim().is_empty() {
                return Err(
                    DeterministicContextError::InvalidDependencyVersion,
                );
            }
        }

        Ok(())
    }

    pub fn environment_value(&self, key: &str) -> Option<&str> {
        self.environment_snapshot
            .get(key)
            .map(String::as_str)
    }

    pub fn parameter(&self, key: &str) -> Option<&str> {
        self.execution_parameters
            .get(key)
            .map(String::as_str)
    }

    pub fn dependency_version(&self, name: &str) -> Option<&str> {
        self.dependency_versions
            .get(name)
            .map(String::as_str)
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Deterministic context errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeterministicContextError {
    Configuration(ReproducibilityError),
    UnsupportedSchemaVersion(u32),
    EmptyExecutionId,
    EmptyAlgorithmVersion,
    MissingRandomSeed,
    InvalidConfigurationFingerprint,
    InvalidEnvironmentEntry,
    InvalidExecutionParameter,
    InvalidDependencyVersion,
}

impl From<ReproducibilityError> for DeterministicContextError {
    fn from(error: ReproducibilityError) -> Self {
        Self::Configuration(error)
    }
}

impl fmt::Display for DeterministicContextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(error) => {
                write!(formatter, "invalid reproducibility configuration: {error}")
            }
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported execution context schema: {version}")
            }
            Self::EmptyExecutionId => {
                write!(formatter, "execution identifier is empty")
            }
            Self::EmptyAlgorithmVersion => {
                write!(formatter, "algorithm version is empty")
            }
            Self::MissingRandomSeed => {
                write!(formatter, "deterministic context requires a random seed")
            }
            Self::InvalidConfigurationFingerprint => {
                write!(formatter, "configuration fingerprint must be lowercase SHA-256 hex")
            }
            Self::InvalidEnvironmentEntry => {
                write!(formatter, "environment snapshot contains an empty key or value")
            }
            Self::InvalidExecutionParameter => {
                write!(formatter, "execution parameters contain an empty key or value")
            }
            Self::InvalidDependencyVersion => {
                write!(formatter, "dependency name or version is empty")
            }
        }
    }
}

impl std::error::Error for DeterministicContextError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_reproducibility::ReproducibilityDependency;

    fn config() -> ReproducibilityConfig {
        let mut config = ReproducibilityConfig::strict(1234);
        config.environment.insert(
            "platform".to_string(),
            "test-platform".to_string(),
        );
        config.execution_parameters.insert(
            "batch_size".to_string(),
            "32".to_string(),
        );
        config.dependencies.push(ReproducibilityDependency {
            name: "serde".to_string(),
            version: "1.0.0".to_string(),
            source: Some("crates.io".to_string()),
        });
        config
    }

    #[test]
    fn builds_context_from_valid_config() {
        let context = DeterministicExecutionContext::from_config(
            "execution-001",
            "veritas-algorithm-v1",
            &config(),
        )
        .unwrap();

        assert_eq!(context.random_seed, 1234);
        assert_eq!(context.execution_id, "execution-001");
        assert!(context.validate().is_ok());
    }

    #[test]
    fn rejects_empty_execution_id() {
        let result = DeterministicExecutionContext::from_config(
            " ",
            "algorithm-v1",
            &config(),
        );

        assert_eq!(
            result,
            Err(DeterministicContextError::EmptyExecutionId)
        );
    }

    #[test]
    fn rejects_empty_algorithm_version() {
        let result = DeterministicExecutionContext::from_config(
            "execution-001",
            "",
            &config(),
        );

        assert_eq!(
            result,
            Err(DeterministicContextError::EmptyAlgorithmVersion)
        );
    }

    #[test]
    fn rejects_missing_seed() {
        let mut reproducibility = config();
        reproducibility.random_seed = None;
        reproducibility.determinism_policy =
            crate::archive_reproducibility::DeterminismPolicy::BestEffort;

        let result = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &reproducibility,
        );

        assert_eq!(
            result,
            Err(DeterministicContextError::MissingRandomSeed)
        );
    }

    #[test]
    fn reads_environment_parameters_and_dependencies() {
        let context = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &config(),
        )
        .unwrap();

        assert_eq!(
            context.environment_value("platform"),
            Some("test-platform")
        );
        assert_eq!(context.parameter("batch_size"), Some("32"));
        assert_eq!(context.dependency_version("serde"), Some("1.0.0"));
    }

    #[test]
    fn accepts_valid_configuration_fingerprint() {
        let context = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &config(),
        )
        .unwrap()
        .with_configuration_fingerprint("a".repeat(64))
        .unwrap();

        assert!(context.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_configuration_fingerprint() {
        let context = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &config(),
        )
        .unwrap();

        assert_eq!(
            context.with_configuration_fingerprint("not-a-digest"),
            Err(
                DeterministicContextError::InvalidConfigurationFingerprint
            )
        );
    }

    #[test]
    fn rejects_invalid_environment_entry() {
        let mut context = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &config(),
        )
        .unwrap();

        context.environment_snapshot.insert(
            "platform".to_string(),
            String::new(),
        );

        assert_eq!(
            context.validate(),
            Err(DeterministicContextError::InvalidEnvironmentEntry)
        );
    }

    #[test]
    fn supports_json_round_trip() {
        let context = DeterministicExecutionContext::from_config(
            "execution-001",
            "algorithm-v1",
            &config(),
        )
        .unwrap();

        let json = serde_json::to_string(&context).unwrap();
        let restored: DeterministicExecutionContext =
            serde_json::from_str(&json).unwrap();

        assert_eq!(context, restored);
        assert!(restored.validate().is_ok());
    }
}
