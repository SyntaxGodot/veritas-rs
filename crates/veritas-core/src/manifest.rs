
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::fingerprint::Fingerprint;
use crate::{VerificationConfig, VeritasError, VeritasResult};

/// Current experiment manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Environment information associated with an experiment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EnvironmentMetadata {
    /// Operating system identifier.
    pub operating_system: String,

    /// CPU architecture identifier.
    pub architecture: String,

    /// Rust compiler version, if available.
    pub rustc_version: Option<String>,

    /// Additional environment properties.
    pub properties: BTreeMap<String, String>,
}

/// A fingerprinted artifact associated with an experiment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Human-readable artifact name.
    pub name: String,

    /// Artifact fingerprint.
    pub fingerprint: Fingerprint,

    /// Optional artifact description.
    pub description: Option<String>,
}

/// Machine-readable record of a verification experiment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExperimentManifest {
    /// Manifest schema version.
    pub schema_version: u32,

    /// Unique experiment identifier.
    pub experiment_id: String,

    /// VERITAS-RS software version.
    pub software_version: String,

    /// Experiment creation time in Unix milliseconds.
    pub created_at_unix_ms: u64,

    /// Optional random seed used by the experiment.
    pub random_seed: Option<u64>,

    /// Verification configuration used for the experiment.
    pub configuration: VerificationConfig,

    /// Fingerprinted artifacts associated with the experiment.
    pub artifacts: Vec<ArtifactRecord>,

    /// Environment information.
    pub environment: Option<EnvironmentMetadata>,

    /// Optional source-control commit identifier.
    pub git_commit: Option<String>,
}

impl ExperimentManifest {
    /// Creates a new experiment manifest.
    pub fn new(
        experiment_id: impl Into<String>,
        configuration: VerificationConfig,
        created_at_unix_ms: u64,
    ) -> VeritasResult<Self> {
        let experiment_id = experiment_id.into();

        if experiment_id.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Experiment identifier cannot be empty.".to_owned(),
            ));
        }

        configuration.validate()?;

        Ok(Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            experiment_id,
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            created_at_unix_ms,
            random_seed: None,
            configuration,
            artifacts: Vec::new(),
            environment: None,
            git_commit: None,
        })
    }

    /// Sets the random seed associated with the experiment.
    pub fn set_random_seed(&mut self, seed: u64) {
        self.random_seed = Some(seed);
    }

    /// Sets the execution environment.
    pub fn set_environment(&mut self, environment: EnvironmentMetadata) {
        self.environment = Some(environment);
    }

    /// Sets the source-control commit identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if the commit identifier is empty.
    pub fn set_git_commit(
        &mut self,
        commit: impl Into<String>,
    ) -> VeritasResult<()> {
        let commit = commit.into();

        if commit.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Git commit identifier cannot be empty.".to_owned(),
            ));
        }

        self.git_commit = Some(commit);
        Ok(())
    }

    /// Adds a fingerprinted artifact to the manifest.
    ///
    /// Artifact names must be unique within a manifest.
    pub fn add_artifact(&mut self, artifact: ArtifactRecord) -> VeritasResult<()> {
        if artifact.name.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Artifact name cannot be empty.".to_owned(),
            ));
        }

        artifact.fingerprint.validate()?;

        if self.artifacts.iter().any(|existing| existing.name == artifact.name) {
            return Err(VeritasError::InvalidInput(
                "Artifact names must be unique within a manifest.".to_owned(),
            ));
        }

        self.artifacts.push(artifact);
        Ok(())
    }

    /// Validates the complete experiment manifest.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(VeritasError::InvalidInput(
                "Unsupported experiment manifest schema version.".to_owned(),
            ));
        }

        if self.experiment_id.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Experiment identifier cannot be empty.".to_owned(),
            ));
        }

        if self.software_version.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Software version cannot be empty.".to_owned(),
            ));
        }

        self.configuration.validate()?;

        let mut names = std::collections::BTreeSet::new();

        for artifact in &self.artifacts {
            if artifact.name.trim().is_empty() {
                return Err(VeritasError::InvalidInput(
                    "Artifact name cannot be empty.".to_owned(),
                ));
            }

            if !names.insert(&artifact.name) {
                return Err(VeritasError::InvalidInput(
                    "Duplicate artifact names found in manifest.".to_owned(),
                ));
            }

            artifact.fingerprint.validate()?;
        }

        if self.git_commit.as_ref().is_some_and(|commit| commit.trim().is_empty()) {
            return Err(VeritasError::InvalidInput(
                "Git commit identifier cannot be empty.".to_owned(),
            ));
        }

        Ok(())
    }

    /// Serializes the manifest into pretty-printed JSON.
    pub fn to_json(&self) -> VeritasResult<String> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Restores and validates a manifest from JSON.
    pub fn from_json(json: &str) -> VeritasResult<Self> {
        let manifest: Self = serde_json::from_str(json)?;
        manifest.validate()?;
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::fingerprint_bytes;

    fn create_manifest() -> ExperimentManifest {
        ExperimentManifest::new(
            "experiment-001",
            VerificationConfig::default(),
            1_800_000_000_000,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_manifest() {
        let manifest = create_manifest();

        assert!(manifest.validate().is_ok());
        assert_eq!(manifest.schema_version, MANIFEST_SCHEMA_VERSION);
    }

    #[test]
    fn rejects_empty_experiment_identifier() {
        let result = ExperimentManifest::new(
            " ",
            VerificationConfig::default(),
            100,
        );

        assert!(result.is_err());
    }

    #[test]
    fn adds_fingerprinted_artifact() {
        let mut manifest = create_manifest();

        let artifact = ArtifactRecord {
            name: "model.bin".to_owned(),
            fingerprint: fingerprint_bytes(
                b"model contents",
                "model",
            )
            .unwrap(),
            description: Some("Experimental model artifact".to_owned()),
        };

        manifest.add_artifact(artifact).unwrap();

        assert_eq!(manifest.artifacts.len(), 1);
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn rejects_duplicate_artifact_names() {
        let mut manifest = create_manifest();

        let artifact = ArtifactRecord {
            name: "dataset.bin".to_owned(),
            fingerprint: fingerprint_bytes(b"data", "dataset").unwrap(),
            description: None,
        };

        manifest.add_artifact(artifact.clone()).unwrap();

        assert!(manifest.add_artifact(artifact).is_err());
    }

    #[test]
    fn stores_experiment_metadata() {
        let mut manifest = create_manifest();

        manifest.set_random_seed(42);

        manifest.set_environment(EnvironmentMetadata {
            operating_system: "linux".to_owned(),
            architecture: "x86_64".to_owned(),
            rustc_version: Some("1.85.0".to_owned()),
            properties: BTreeMap::new(),
        });

        manifest.set_git_commit("abcdef123456").unwrap();

        assert_eq!(manifest.random_seed, Some(42));
        assert_eq!(
            manifest.git_commit.as_deref(),
            Some("abcdef123456")
        );
        assert!(manifest.environment.is_some());
    }

    #[test]
    fn rejects_empty_git_commit() {
        let mut manifest = create_manifest();

        assert!(manifest.set_git_commit(" ").is_err());
    }

    #[test]
    fn manifest_round_trips_through_json() {
        let mut manifest = create_manifest();

        manifest.set_random_seed(12345);

        let json = manifest.to_json().unwrap();
        let restored = ExperimentManifest::from_json(&json).unwrap();

        assert_eq!(manifest, restored);
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut manifest = create_manifest();

        manifest.schema_version = 999;

        assert!(manifest.validate().is_err());
    }
}
