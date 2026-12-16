use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-EXECUTION-ATTESTATION-V1\0";

const MAX_IDENTIFIER_LENGTH: usize = 512;
const MAX_METADATA_ENTRIES: usize = 256;
const MAX_METADATA_VALUE_LENGTH: usize = 4096;
const MAX_TIMESTAMP: u64 = 253_402_300_799;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionAttestation {
    pub schema_version: u32,
    pub attestation_id: String,
    pub experiment_id: String,
    pub execution_id: String,
    pub started_at: u64,
    pub completed_at: u64,
    pub outcome: ExecutionOutcome,
    pub environment_digest: [u8; 32],
    pub dependency_lock_digest: [u8; 32],
    pub reproducibility_fingerprint: [u8; 32],
    pub artifact_digest: Option<[u8; 32]>,
    pub exit_code: Option<i32>,
    pub metadata: BTreeMap<String, String>,
    pub commitment: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AttestationError {
    #[error("an attestation identifier is empty or too long")]
    InvalidIdentifier,

    #[error("execution timestamps are invalid")]
    InvalidTimestamps,

    #[error("metadata exceeds configured limits")]
    InvalidMetadata,

    #[error("execution outcome and exit code are inconsistent")]
    InconsistentOutcome,

    #[error("attestation commitment does not match its contents")]
    CommitmentMismatch,

    #[error("unsupported attestation schema version")]
    UnsupportedVersion,
}

impl ExecutionAttestation {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn create(
        attestation_id: String,
        experiment_id: String,
        execution_id: String,
        started_at: u64,
        completed_at: u64,
        outcome: ExecutionOutcome,
        environment_digest: [u8; 32],
        dependency_lock_digest: [u8; 32],
        reproducibility_fingerprint: [u8; 32],
        artifact_digest: Option<[u8; 32]>,
        exit_code: Option<i32>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, AttestationError> {
        let mut attestation = Self {
            schema_version: Self::CURRENT_VERSION,
            attestation_id,
            experiment_id,
            execution_id,
            started_at,
            completed_at,
            outcome,
            environment_digest,
            dependency_lock_digest,
            reproducibility_fingerprint,
            artifact_digest,
            exit_code,
            metadata,
            commitment: [0u8; 32],
        };

        attestation.validate_fields()?;
        attestation.commitment = attestation.calculate_commitment();

        Ok(attestation)
    }

    pub fn validate(&self) -> Result<(), AttestationError> {
        if self.schema_version != Self::CURRENT_VERSION {
            return Err(AttestationError::UnsupportedVersion);
        }

        self.validate_fields()?;

        if self.commitment != self.calculate_commitment() {
            return Err(AttestationError::CommitmentMismatch);
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), AttestationError> {
        for value in [
            &self.attestation_id,
            &self.experiment_id,
            &self.execution_id,
        ] {
            if value.trim().is_empty()
                || value.len() > MAX_IDENTIFIER_LENGTH
                || value.trim() != value
            {
                return Err(AttestationError::InvalidIdentifier);
            }
        }

        if self.started_at == 0
            || self.completed_at < self.started_at
            || self.completed_at > MAX_TIMESTAMP
            || self.started_at > MAX_TIMESTAMP
        {
            return Err(AttestationError::InvalidTimestamps);
        }

        if self.metadata.len() > MAX_METADATA_ENTRIES
            || self.metadata.iter().any(|(key, value)| {
                key.trim().is_empty()
                    || key.len() > MAX_IDENTIFIER_LENGTH
                    || value.len() > MAX_METADATA_VALUE_LENGTH
            })
        {
            return Err(AttestationError::InvalidMetadata);
        }

        let consistent = match self.outcome {
            ExecutionOutcome::Succeeded => self.exit_code == Some(0),
            ExecutionOutcome::Failed => {
                self.exit_code.is_some_and(|code| code != 0)
            }
            ExecutionOutcome::Cancelled
            | ExecutionOutcome::TimedOut
            | ExecutionOutcome::Incomplete => true,
        };

        if !consistent {
            return Err(AttestationError::InconsistentOutcome);
        }

        Ok(())
    }

    fn calculate_commitment(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(self.schema_version.to_be_bytes());

        Self::update_string(&mut hasher, &self.attestation_id);
        Self::update_string(&mut hasher, &self.experiment_id);
        Self::update_string(&mut hasher, &self.execution_id);

        hasher.update(self.started_at.to_be_bytes());
        hasher.update(self.completed_at.to_be_bytes());

        let outcome = match self.outcome {
            ExecutionOutcome::Succeeded => 0u8,
            ExecutionOutcome::Failed => 1u8,
            ExecutionOutcome::Cancelled => 2u8,
            ExecutionOutcome::TimedOut => 3u8,
            ExecutionOutcome::Incomplete => 4u8,
        };

        hasher.update([outcome]);

        hasher.update(self.environment_digest);
        hasher.update(self.dependency_lock_digest);
        hasher.update(self.reproducibility_fingerprint);

        match self.artifact_digest {
            Some(digest) => {
                hasher.update([1u8]);
                hasher.update(digest);
            }
            None => hasher.update([0u8]),
        }

        match self.exit_code {
            Some(code) => {
                hasher.update([1u8]);
                hasher.update(code.to_be_bytes());
            }
            None => hasher.update([0u8]),
        }

        hasher.update((self.metadata.len() as u64).to_be_bytes());

        for (key, value) in &self.metadata {
            Self::update_string(&mut hasher, key);
            Self::update_string(&mut hasher, value);
        }

        hasher.finalize().into()
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    pub fn commitment_hex(&self) -> String {
        self.commitment
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn duration_seconds(&self) -> u64 {
        self.completed_at - self.started_at
    }

    pub fn is_successful(&self) -> bool {
        self.outcome == ExecutionOutcome::Succeeded
            && self.exit_code == Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ExecutionAttestation {
        let mut metadata = BTreeMap::new();
        metadata.insert(
            "runner".to_string(),
            "veritas-ci".to_string(),
        );

        ExecutionAttestation::create(
            "attestation-001".to_string(),
            "experiment-001".to_string(),
            "execution-001".to_string(),
            1_800_000_000,
            1_800_000_010,
            ExecutionOutcome::Succeeded,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            Some([4u8; 32]),
            Some(0),
            metadata,
        )
        .expect("valid attestation")
    }

    #[test]
    fn creates_valid_attestation() {
        let attestation = sample();
        assert!(attestation.validate().is_ok());
    }

    #[test]
    fn calculates_execution_duration() {
        let attestation = sample();
        assert_eq!(attestation.duration_seconds(), 10);
    }

    #[test]
    fn identifies_successful_execution() {
        assert!(sample().is_successful());
    }

    #[test]
    fn detects_modified_metadata() {
        let mut attestation = sample();

        attestation.metadata.insert(
            "runner".to_string(),
            "modified-runner".to_string(),
        );

        assert_eq!(
            attestation.validate(),
            Err(AttestationError::CommitmentMismatch)
        );
    }

    #[test]
    fn detects_modified_environment_digest() {
        let mut attestation = sample();
        attestation.environment_digest = [9u8; 32];

        assert_eq!(
            attestation.validate(),
            Err(AttestationError::CommitmentMismatch)
        );
    }

    #[test]
    fn rejects_invalid_timestamp_order() {
        let result = ExecutionAttestation::create(
            "attestation".to_string(),
            "experiment".to_string(),
            "execution".to_string(),
            100,
            99,
            ExecutionOutcome::Succeeded,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            None,
            Some(0),
            BTreeMap::new(),
        );

        assert_eq!(
            result,
            Err(AttestationError::InvalidTimestamps)
        );
    }

    #[test]
    fn rejects_inconsistent_success_exit_code() {
        let result = ExecutionAttestation::create(
            "attestation".to_string(),
            "experiment".to_string(),
            "execution".to_string(),
            100,
            101,
            ExecutionOutcome::Succeeded,
            [1u8; 32],
            [2u8; 32],
            [3u8; 32],
            None,
            Some(1),
            BTreeMap::new(),
        );

        assert_eq!(
            result,
            Err(AttestationError::InconsistentOutcome)
        );
    }

    #[test]
    fn commitment_is_deterministic() {
        let first = sample();
        let second = sample();

        assert_eq!(first.commitment, second.commitment);
    }
}
