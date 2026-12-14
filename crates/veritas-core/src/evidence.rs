
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::{VeritasError, VeritasResult};

/// Classification of verification evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EvidenceKind {
    /// Numerical measurement produced by a verification procedure.
    Numerical,

    /// Human-readable or machine-generated observation.
    Observation,

    /// Cryptographic fingerprint of an artifact.
    ArtifactFingerprint,

    /// Metadata describing an experimental execution.
    ExperimentMetadata,

    /// Evidence produced by a metamorphic verification test.
    Metamorphic,
}

/// Structured evidence associated with a verification operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// Stable identifier for this evidence record.
    pub id: String,

    /// Evidence classification.
    pub kind: EvidenceKind,

    /// Name of the verification procedure that produced the evidence.
    pub source: String,

    /// UTC timestamp represented as Unix time in milliseconds.
    pub timestamp_unix_ms: u64,

    /// Structured evidence payload.
    pub payload: BTreeMap<String, Value>,

    /// Optional reference to an external artifact.
    pub artifact_reference: Option<String>,
}

impl EvidenceRecord {
    /// Creates a new evidence record.
    ///
    /// # Errors
    ///
    /// Returns an error when the identifier or source is empty.
    pub fn new(
        id: impl Into<String>,
        kind: EvidenceKind,
        source: impl Into<String>,
        timestamp_unix_ms: u64,
    ) -> VeritasResult<Self> {
        let id = id.into();
        let source = source.into();

        if id.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Evidence identifier cannot be empty.".to_owned(),
            ));
        }

        if source.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Evidence source cannot be empty.".to_owned(),
            ));
        }

        Ok(Self {
            id,
            kind,
            source,
            timestamp_unix_ms,
            payload: BTreeMap::new(),
            artifact_reference: None,
        })
    }

    /// Inserts a structured payload value.
    pub fn insert(
        &mut self,
        key: impl Into<String>,
        value: Value,
    ) -> VeritasResult<()> {
        let key = key.into();

        if key.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Evidence payload keys cannot be empty.".to_owned(),
            ));
        }

        self.payload.insert(key, value);
        Ok(())
    }

    /// Sets an external artifact reference.
    ///
    /// # Errors
    ///
    /// Returns an error if the reference is empty.
    pub fn set_artifact_reference(
        &mut self,
        reference: impl Into<String>,
    ) -> VeritasResult<()> {
        let reference = reference.into();

        if reference.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Artifact reference cannot be empty.".to_owned(),
            ));
        }

        self.artifact_reference = Some(reference);
        Ok(())
    }

    /// Validates the evidence record.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.id.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Evidence identifier cannot be empty.".to_owned(),
            ));
        }

        if self.source.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Evidence source cannot be empty.".to_owned(),
            ));
        }

        if self.payload.keys().any(|key| key.trim().is_empty()) {
            return Err(VeritasError::InvalidInput(
                "Evidence payload contains an empty key.".to_owned(),
            ));
        }

        if self
            .artifact_reference
            .as_ref()
            .is_some_and(|reference| reference.trim().is_empty())
        {
            return Err(VeritasError::InvalidInput(
                "Artifact reference cannot be empty.".to_owned(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn creates_valid_evidence_record() {
        let record = EvidenceRecord::new(
            "evidence-001",
            EvidenceKind::Numerical,
            "relative-error-check",
            1_800_000_000_000,
        );

        assert!(record.is_ok());
    }

    #[test]
    fn rejects_empty_identifier() {
        assert!(
            EvidenceRecord::new(
                " ",
                EvidenceKind::Observation,
                "test",
                100,
            )
            .is_err()
        );
    }

    #[test]
    fn inserts_structured_payload() {
        let mut record = EvidenceRecord::new(
            "evidence-002",
            EvidenceKind::Numerical,
            "metric-check",
            100,
        )
        .unwrap();

        record.insert("relative_error", json!(0.00001)).unwrap();

        assert_eq!(
            record.payload.get("relative_error"),
            Some(&json!(0.00001))
        );
    }

    #[test]
    fn rejects_empty_payload_key() {
        let mut record = EvidenceRecord::new(
            "evidence-003",
            EvidenceKind::Observation,
            "test",
            100,
        )
        .unwrap();

        assert!(record.insert(" ", json!("invalid")).is_err());
    }

    #[test]
    fn stores_artifact_reference() {
        let mut record = EvidenceRecord::new(
            "evidence-004",
            EvidenceKind::ArtifactFingerprint,
            "artifact-check",
            100,
        )
        .unwrap();

        record
            .set_artifact_reference("artifacts/model.blake3")
            .unwrap();

        assert_eq!(
            record.artifact_reference.as_deref(),
            Some("artifacts/model.blake3")
        );
    }

    #[test]
    fn rejects_empty_artifact_reference() {
        let mut record = EvidenceRecord::new(
            "evidence-005",
            EvidenceKind::ArtifactFingerprint,
            "artifact-check",
            100,
        )
        .unwrap();

        assert!(record.set_artifact_reference(" ").is_err());
    }

    #[test]
    fn evidence_round_trips_through_json() {
        let mut record = EvidenceRecord::new(
            "evidence-006",
            EvidenceKind::ExperimentMetadata,
            "experiment-runner",
            100,
        )
        .unwrap();

        record.insert("seed", json!(42)).unwrap();

        let json = serde_json::to_string(&record).unwrap();
        let restored: EvidenceRecord = serde_json::from_str(&json).unwrap();

        assert_eq!(record, restored);
    }
}
