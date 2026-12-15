//! Reproducibility configuration for VERITAS archive generation.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Current reproducibility configuration schema.
pub const REPRODUCIBILITY_SCHEMA_VERSION: u32 = 1;

/// Policy for handling nondeterministic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeterminismPolicy {
    /// Reject operations that cannot satisfy deterministic requirements.
    Strict,

    /// Permit nondeterminism but record known sources.
    BestEffort,

    /// Do not enforce deterministic execution.
    Disabled,
}

/// Floating-point behavior expected during execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FloatingPointPolicy {
    /// Require deterministic operation ordering where supported.
    DeterministicOrder,

    /// Permit platform-specific floating-point behavior.
    PlatformNative,

    /// Require exact integer or fixed-point arithmetic for supported stages.
    ExactArithmetic,
}

/// Description of a software dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityDependency {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
}

/// Reproducibility configuration for one execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityConfig {
    pub schema_version: u32,
    pub determinism_policy: DeterminismPolicy,
    pub floating_point_policy: FloatingPointPolicy,
    pub random_seed: Option<u64>,
    pub require_locked_dependencies: bool,
    pub require_environment_fingerprint: bool,
    pub environment: BTreeMap<String, String>,
    pub dependencies: Vec<ReproducibilityDependency>,
    pub execution_parameters: BTreeMap<String, String>,
    pub nondeterminism_sources: Vec<String>,
}

impl ReproducibilityConfig {
    /// Creates a strict reproducibility configuration.
    pub fn strict(seed: u64) -> Self {
        Self {
            schema_version: REPRODUCIBILITY_SCHEMA_VERSION,
            determinism_policy: DeterminismPolicy::Strict,
            floating_point_policy: FloatingPointPolicy::DeterministicOrder,
            random_seed: Some(seed),
            require_locked_dependencies: true,
            require_environment_fingerprint: true,
            environment: BTreeMap::new(),
            dependencies: Vec::new(),
            execution_parameters: BTreeMap::new(),
            nondeterminism_sources: Vec::new(),
        }
    }

    /// Creates a best-effort reproducibility configuration.
    pub fn best_effort(seed: Option<u64>) -> Self {
        Self {
            schema_version: REPRODUCIBILITY_SCHEMA_VERSION,
            determinism_policy: DeterminismPolicy::BestEffort,
            floating_point_policy: FloatingPointPolicy::PlatformNative,
            random_seed: seed,
            require_locked_dependencies: false,
            require_environment_fingerprint: false,
            environment: BTreeMap::new(),
            dependencies: Vec::new(),
            execution_parameters: BTreeMap::new(),
            nondeterminism_sources: Vec::new(),
        }
    }

    pub fn with_environment(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.environment.insert(key.into(), value.into());
        self
    }

    pub fn with_execution_parameter(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.execution_parameters.insert(key.into(), value.into());
        self
    }

    pub fn add_dependency(
        &mut self,
        dependency: ReproducibilityDependency,
    ) -> Result<(), ReproducibilityError> {
        if dependency.name.trim().is_empty() {
            return Err(ReproducibilityError::EmptyDependencyName);
        }

        if dependency.version.trim().is_empty() {
            return Err(ReproducibilityError::EmptyDependencyVersion(
                dependency.name,
            ));
        }

        if self.dependencies.iter().any(|existing| {
            existing.name == dependency.name
        }) {
            return Err(ReproducibilityError::DuplicateDependency(
                dependency.name,
            ));
        }

        self.dependencies.push(dependency);
        self.dependencies.sort_by(|left, right| {
            left.name.cmp(&right.name)
        });

        Ok(())
    }

    pub fn add_nondeterminism_source(
        &mut self,
        source: impl Into<String>,
    ) -> Result<(), ReproducibilityError> {
        let source = source.into();

        if source.trim().is_empty() {
            return Err(ReproducibilityError::EmptyNondeterminismSource);
        }

        if self.nondeterminism_sources.contains(&source) {
            return Err(ReproducibilityError::DuplicateNondeterminismSource(
                source,
            ));
        }

        self.nondeterminism_sources.push(source);
        self.nondeterminism_sources.sort();

        Ok(())
    }

    /// Validates internal configuration consistency.
    pub fn validate(&self) -> Result<(), ReproducibilityError> {
        if self.schema_version != REPRODUCIBILITY_SCHEMA_VERSION {
            return Err(ReproducibilityError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.determinism_policy == DeterminismPolicy::Strict {
            if self.random_seed.is_none() {
                return Err(ReproducibilityError::MissingRandomSeed);
            }

            if !self.require_locked_dependencies {
                return Err(
                    ReproducibilityError::StrictModeRequiresLockedDependencies,
                );
            }

            if !self.require_environment_fingerprint {
                return Err(
                    ReproducibilityError::StrictModeRequiresEnvironmentFingerprint,
                );
            }

            if !self.nondeterminism_sources.is_empty() {
                return Err(
                    ReproducibilityError::NondeterminismInStrictMode,
                );
            }
        }

        for (key, value) in &self.environment {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(ReproducibilityError::EmptyEnvironmentEntry);
            }
        }

        for (key, value) in &self.execution_parameters {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(ReproducibilityError::EmptyExecutionParameter);
            }
        }

        for dependency in &self.dependencies {
            if dependency.name.trim().is_empty() {
                return Err(ReproducibilityError::EmptyDependencyName);
            }

            if dependency.version.trim().is_empty() {
                return Err(ReproducibilityError::EmptyDependencyVersion(
                    dependency.name.clone(),
                ));
            }
        }

        Ok(())
    }
}

/// Reproducibility configuration errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReproducibilityError {
    UnsupportedSchemaVersion(u32),
    MissingRandomSeed,
    StrictModeRequiresLockedDependencies,
    StrictModeRequiresEnvironmentFingerprint,
    NondeterminismInStrictMode,
    EmptyEnvironmentEntry,
    EmptyExecutionParameter,
    EmptyDependencyName,
    EmptyDependencyVersion(String),
    DuplicateDependency(String),
    EmptyNondeterminismSource,
    DuplicateNondeterminismSource(String),
}

impl fmt::Display for ReproducibilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(
                    formatter,
                    "unsupported reproducibility schema version: {version}"
                )
            }
            Self::MissingRandomSeed => {
                write!(formatter, "strict mode requires a random seed")
            }
            Self::StrictModeRequiresLockedDependencies => {
                write!(formatter, "strict mode requires locked dependencies")
            }
            Self::StrictModeRequiresEnvironmentFingerprint => {
                write!(
                    formatter,
                    "strict mode requires an environment fingerprint"
                )
            }
            Self::NondeterminismInStrictMode => {
                write!(
                    formatter,
                    "strict mode cannot declare nondeterminism sources"
                )
            }
            Self::EmptyEnvironmentEntry => {
                write!(formatter, "environment key or value is empty")
            }
            Self::EmptyExecutionParameter => {
                write!(formatter, "execution parameter key or value is empty")
            }
            Self::EmptyDependencyName => {
                write!(formatter, "dependency name is empty")
            }
            Self::EmptyDependencyVersion(name) => {
                write!(formatter, "dependency version is empty: {name}")
            }
            Self::DuplicateDependency(name) => {
                write!(formatter, "duplicate dependency: {name}")
            }
            Self::EmptyNondeterminismSource => {
                write!(formatter, "nondeterminism source is empty")
            }
            Self::DuplicateNondeterminismSource(source) => {
                write!(
                    formatter,
                    "duplicate nondeterminism source: {source}"
                )
            }
        }
    }
}

impl std::error::Error for ReproducibilityError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn dependency(name: &str, version: &str) -> ReproducibilityDependency {
        ReproducibilityDependency {
            name: name.to_string(),
            version: version.to_string(),
            source: Some("crates.io".to_string()),
        }
    }

    #[test]
    fn creates_valid_strict_configuration() {
        let config = ReproducibilityConfig::strict(42);

        assert!(config.validate().is_ok());
        assert_eq!(config.random_seed, Some(42));
    }

    #[test]
    fn creates_valid_best_effort_configuration() {
        let config = ReproducibilityConfig::best_effort(None);

        assert!(config.validate().is_ok());
        assert_eq!(
            config.determinism_policy,
            DeterminismPolicy::BestEffort
        );
    }

    #[test]
    fn rejects_strict_mode_without_seed() {
        let mut config = ReproducibilityConfig::strict(42);
        config.random_seed = None;

        assert_eq!(
            config.validate(),
            Err(ReproducibilityError::MissingRandomSeed)
        );
    }

    #[test]
    fn rejects_nondeterminism_in_strict_mode() {
        let mut config = ReproducibilityConfig::strict(42);
        config
            .nondeterminism_sources
            .push("hardware_parallelism".to_string());

        assert_eq!(
            config.validate(),
            Err(ReproducibilityError::NondeterminismInStrictMode)
        );
    }

    #[test]
    fn adds_dependencies_in_sorted_order() {
        let mut config = ReproducibilityConfig::strict(42);

        config.add_dependency(dependency("serde", "1.0")).unwrap();
        config.add_dependency(dependency("sha2", "0.10")).unwrap();

        assert_eq!(config.dependencies[0].name, "serde");
        assert_eq!(config.dependencies[1].name, "sha2");
    }

    #[test]
    fn rejects_duplicate_dependencies() {
        let mut config = ReproducibilityConfig::strict(42);

        config.add_dependency(dependency("serde", "1.0")).unwrap();

        assert_eq!(
            config.add_dependency(dependency("serde", "2.0")),
            Err(ReproducibilityError::DuplicateDependency(
                "serde".to_string()
            ))
        );
    }

    #[test]
    fn supports_environment_and_parameters() {
        let config = ReproducibilityConfig::best_effort(Some(7))
            .with_environment("os", "windows")
            .with_execution_parameter("batch_size", "32");

        assert!(config.validate().is_ok());
        assert_eq!(
            config.environment.get("os"),
            Some(&"windows".to_string())
        );
    }

    #[test]
    fn rejects_empty_environment_values() {
        let mut config = ReproducibilityConfig::best_effort(None);
        config.environment.insert("os".to_string(), String::new());

        assert_eq!(
            config.validate(),
            Err(ReproducibilityError::EmptyEnvironmentEntry)
        );
    }

    #[test]
    fn rejects_empty_execution_parameters() {
        let mut config = ReproducibilityConfig::best_effort(None);
        config
            .execution_parameters
            .insert(String::new(), "32".to_string());

        assert_eq!(
            config.validate(),
            Err(ReproducibilityError::EmptyExecutionParameter)
        );
    }

    #[test]
    fn serializes_and_deserializes_configuration() {
        let mut config = ReproducibilityConfig::strict(42);
        config
            .add_dependency(dependency("serde", "1.0"))
            .unwrap();

        let json = serde_json::to_string(&config).unwrap();
        let restored: ReproducibilityConfig =
            serde_json::from_str(&json).unwrap();

        assert_eq!(config, restored);
        assert!(restored.validate().is_ok());
    }
}
