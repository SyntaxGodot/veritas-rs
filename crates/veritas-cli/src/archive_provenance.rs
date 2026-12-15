//! Provenance metadata for VERITAS-RS archive artifacts.
//!
//! Provenance describes the origin and production context of an artifact.
//! It is descriptive metadata, not proof of authenticity by itself.
//! Cryptographic signatures and trusted verification are separate controls.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Origin category of an archived artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceOrigin {
    ResearchExperiment,
    ModelTraining,
    ModelEvaluation,
    DataProcessing,
    ManualCreation,
    ExternalImport,
    Other(String),
}

/// Identity of the software that produced an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSoftware {
    pub name: String,
    pub version: String,
    pub build_identifier: Option<String>,
}

/// Reference to an input artifact used during production.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceInput {
    pub artifact_id: String,
    pub digest_algorithm: String,
    pub digest_hex: String,
    pub role: String,
}

/// Provenance metadata associated with an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveProvenance {
    pub schema_version: u32,
    pub provenance_id: String,
    pub artifact_id: String,
    pub origin: ProvenanceOrigin,
    pub creator: String,
    pub software: ProvenanceSoftware,
    pub created_at_unix: u64,
    pub inputs: Vec<ProvenanceInput>,
    pub description: Option<String>,
}

impl ArchiveProvenance {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// Creates a provenance record.
    pub fn new(
        provenance_id: impl Into<String>,
        artifact_id: impl Into<String>,
        origin: ProvenanceOrigin,
        creator: impl Into<String>,
        software: ProvenanceSoftware,
        created_at_unix: u64,
    ) -> Result<Self, ProvenanceError> {
        let record = Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            provenance_id: provenance_id.into(),
            artifact_id: artifact_id.into(),
            origin,
            creator: creator.into(),
            software,
            created_at_unix,
            inputs: Vec::new(),
            description: None,
        };

        record.validate()?;
        Ok(record)
    }

    /// Adds an input artifact to the provenance record.
    pub fn add_input(
        &mut self,
        input: ProvenanceInput,
    ) -> Result<(), ProvenanceError> {
        validate_input(&input)?;

        if self.inputs.iter().any(|existing| {
            existing.artifact_id == input.artifact_id
        }) {
            return Err(ProvenanceError::DuplicateInput(
                input.artifact_id,
            ));
        }

        self.inputs.push(input);
        Ok(())
    }

    /// Adds an optional human-readable description.
    pub fn with_description(
        mut self,
        description: impl Into<String>,
    ) -> Result<Self, ProvenanceError> {
        self.description = Some(description.into());
        self.validate()?;
        Ok(self)
    }

    /// Validates the complete provenance record.
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(ProvenanceError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.provenance_id.trim().is_empty() {
            return Err(ProvenanceError::EmptyProvenanceId);
        }

        if self.artifact_id.trim().is_empty() {
            return Err(ProvenanceError::EmptyArtifactId);
        }

        if self.creator.trim().is_empty() {
            return Err(ProvenanceError::EmptyCreator);
        }

        if self.software.name.trim().is_empty()
            || self.software.version.trim().is_empty()
        {
            return Err(ProvenanceError::InvalidSoftwareIdentity);
        }

        let mut seen = std::collections::BTreeSet::new();

        for input in &self.inputs {
            validate_input(input)?;

            if !seen.insert(&input.artifact_id) {
                return Err(ProvenanceError::DuplicateInput(
                    input.artifact_id.clone(),
                ));
            }
        }

        if let Some(description) = &self.description {
            if description.trim().is_empty() {
                return Err(ProvenanceError::EmptyDescription);
            }
        }

        Ok(())
    }
}

fn validate_input(input: &ProvenanceInput) -> Result<(), ProvenanceError> {
    if input.artifact_id.trim().is_empty() {
        return Err(ProvenanceError::EmptyInputArtifactId);
    }

    if input.digest_algorithm.trim().is_empty() {
        return Err(ProvenanceError::EmptyInputDigestAlgorithm);
    }

    if input.role.trim().is_empty() {
        return Err(ProvenanceError::EmptyInputRole);
    }

    if input.digest_hex.len() != 64
        || !input
            .digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ProvenanceError::InvalidInputDigest);
    }

    Ok(())
}

/// Provenance validation failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    UnsupportedSchemaVersion(u32),
    EmptyProvenanceId,
    EmptyArtifactId,
    EmptyCreator,
    InvalidSoftwareIdentity,
    EmptyInputArtifactId,
    EmptyInputDigestAlgorithm,
    EmptyInputRole,
    InvalidInputDigest,
    DuplicateInput(String),
    EmptyDescription,
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported provenance schema version: {version}")
            }
            Self::EmptyProvenanceId => formatter.write_str("provenance identifier is empty"),
            Self::EmptyArtifactId => formatter.write_str("artifact identifier is empty"),
            Self::EmptyCreator => formatter.write_str("provenance creator is empty"),
            Self::InvalidSoftwareIdentity => {
                formatter.write_str("software name and version are required")
            }
            Self::EmptyInputArtifactId => {
                formatter.write_str("input artifact identifier is empty")
            }
            Self::EmptyInputDigestAlgorithm => {
                formatter.write_str("input digest algorithm is empty")
            }
            Self::EmptyInputRole => formatter.write_str("input role is empty"),
            Self::InvalidInputDigest => {
                formatter.write_str("input digest must be 64 lowercase hexadecimal characters")
            }
            Self::DuplicateInput(id) => {
                write!(formatter, "duplicate provenance input: {id}")
            }
            Self::EmptyDescription => {
                formatter.write_str("description cannot be empty")
            }
        }
    }
}

impl std::error::Error for ProvenanceError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn software() -> ProvenanceSoftware {
        ProvenanceSoftware {
            name: "VERITAS-RS".to_string(),
            version: "0.1.0".to_string(),
            build_identifier: Some("build-001".to_string()),
        }
    }

    fn input(id: &str) -> ProvenanceInput {
        ProvenanceInput {
            artifact_id: id.to_string(),
            digest_algorithm: "sha256".to_string(),
            digest_hex: "a".repeat(64),
            role: "training_dataset".to_string(),
        }
    }

    fn provenance() -> ArchiveProvenance {
        ArchiveProvenance::new(
            "prov-001",
            "artifact-001",
            ProvenanceOrigin::ResearchExperiment,
            "veritas-pipeline",
            software(),
            1_800_000_000,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_provenance() {
        let record = provenance();

        assert_eq!(record.artifact_id, "artifact-001");
        assert_eq!(record.schema_version, 1);
        assert!(record.validate().is_ok());
    }

    #[test]
    fn adds_input_artifact() {
        let mut record = provenance();

        record.add_input(input("dataset-001")).unwrap();

        assert_eq!(record.inputs.len(), 1);
        assert_eq!(record.inputs[0].artifact_id, "dataset-001");
    }

    #[test]
    fn rejects_duplicate_inputs() {
        let mut record = provenance();

        record.add_input(input("dataset-001")).unwrap();

        assert_eq!(
            record.add_input(input("dataset-001")),
            Err(ProvenanceError::DuplicateInput(
                "dataset-001".to_string()
            ))
        );
    }

    #[test]
    fn rejects_invalid_input_digest() {
        let mut record = provenance();
        let mut invalid = input("dataset-001");
        invalid.digest_hex = "invalid".to_string();

        assert_eq!(
            record.add_input(invalid),
            Err(ProvenanceError::InvalidInputDigest)
        );
    }

    #[test]
    fn rejects_empty_creator() {
        let result = ArchiveProvenance::new(
            "prov-001",
            "artifact-001",
            ProvenanceOrigin::ManualCreation,
            "",
            software(),
            100,
        );

        assert_eq!(result.unwrap_err(), ProvenanceError::EmptyCreator);
    }

    #[test]
    fn serializes_and_deserializes() {
        let mut record = provenance();
        record.add_input(input("dataset-001")).unwrap();

        let json = serde_json::to_string_pretty(&record).unwrap();
        let restored: ArchiveProvenance =
            serde_json::from_str(&json).unwrap();

        restored.validate().unwrap();
        assert_eq!(record, restored);
    }
}
