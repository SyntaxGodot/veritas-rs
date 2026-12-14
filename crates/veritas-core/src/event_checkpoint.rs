//! Exportable integrity checkpoints for event chains.

use serde::{Deserialize, Serialize};

use crate::{EventChain, EventChainError, EventHash};

/// Current event checkpoint schema version.
pub const EVENT_CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// A snapshot of a verified event-chain position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCheckpoint {
    /// Checkpoint schema version.
    pub schema_version: u32,

    /// Experiment identifier.
    pub experiment_id: String,

    /// Sequence number of the last included event.
    pub last_sequence: u64,

    /// Hash of the last included event.
    pub last_hash: EventHash,

    /// Number of events represented by this checkpoint.
    pub event_count: u64,
}

/// Errors produced during checkpoint creation or validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventCheckpointError {
    /// The chain contains no events.
    EmptyChain,

    /// The chain failed integrity verification.
    InvalidChain(EventChainError),

    /// Checkpoint schema version is unsupported.
    UnsupportedVersion(u32),

    /// Checkpoint metadata is inconsistent.
    InvalidCheckpoint,
}

impl EventCheckpoint {
    /// Creates a checkpoint from a verified non-empty event chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the chain is empty or fails verification.
    pub fn from_chain(
        chain: &EventChain,
    ) -> Result<Self, EventCheckpointError> {
        chain
            .verify()
            .map_err(EventCheckpointError::InvalidChain)?;

        let last = chain.events().last()
            .ok_or(EventCheckpointError::EmptyChain)?;

        let event_count = u64::try_from(chain.len())
            .map_err(|_| EventCheckpointError::InvalidCheckpoint)?;

        Ok(Self {
            schema_version: EVENT_CHECKPOINT_SCHEMA_VERSION,
            experiment_id: last.event.experiment_id.clone(),
            last_sequence: last.sequence,
            last_hash: last.hash.clone(),
            event_count,
        })
    }

    /// Validates checkpoint metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if its version or internal fields are invalid.
    pub fn validate(&self) -> Result<(), EventCheckpointError> {
        if self.schema_version != EVENT_CHECKPOINT_SCHEMA_VERSION {
            return Err(
                EventCheckpointError::UnsupportedVersion(
                    self.schema_version
                )
            );
        }

        if self.experiment_id.trim().is_empty()
            || self.event_count == 0
            || self.last_sequence.checked_add(1) != Some(self.event_count)
        {
            return Err(EventCheckpointError::InvalidCheckpoint);
        }

        Ok(())
    }

    /// Checks whether this checkpoint matches the end of a chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the checkpoint is invalid or the chain
    /// does not match its recorded endpoint.
    pub fn verify_chain(
        &self,
        chain: &EventChain,
    ) -> Result<(), EventCheckpointError> {
        self.validate()?;

        chain
            .verify()
            .map_err(EventCheckpointError::InvalidChain)?;

        let last = chain.events().last()
            .ok_or(EventCheckpointError::EmptyChain)?;

        if chain.len() as u64 != self.event_count
            || last.sequence != self.last_sequence
            || last.hash != self.last_hash
            || last.event.experiment_id != self.experiment_id
        {
            return Err(EventCheckpointError::InvalidCheckpoint);
        }

        Ok(())
    }
}

/// Creates a checkpoint and returns its hexadecimal hash.
#[must_use]
pub fn checkpoint_hash(checkpoint: &EventCheckpoint) -> String {
    let serialized = serde_json::to_vec(checkpoint)
        .expect("serializing a checkpoint should not fail");

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"VERITAS-RS:EVENT-CHECKPOINT:v1\0");
    hasher.update(&serialized);

    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PipelineEvent, PipelineEventKind, VerificationStatus};

    fn test_chain() -> EventChain {
        let mut chain = EventChain::new();

        for sequence in 0..3 {
            let event = PipelineEvent::new(
                "checkpoint-experiment",
                sequence,
                30_000 + sequence,
                if sequence == 0 {
                    PipelineEventKind::PipelineStarted
                } else {
                    PipelineEventKind::PipelineCompleted {
                        status: VerificationStatus::Passed,
                    }
                },
            );

            chain.append(event).expect("append event");
        }

        chain
    }

    #[test]
    fn creates_checkpoint_from_valid_chain() {
        let chain = test_chain();
        let checkpoint = EventCheckpoint::from_chain(&chain)
            .expect("checkpoint creation");

        assert_eq!(checkpoint.event_count, 3);
        assert_eq!(checkpoint.last_sequence, 2);
        assert!(checkpoint.validate().is_ok());
    }

    #[test]
    fn rejects_empty_chain() {
        let chain = EventChain::new();

        assert_eq!(
            EventCheckpoint::from_chain(&chain),
            Err(EventCheckpointError::EmptyChain)
        );
    }

    #[test]
    fn verifies_matching_chain() {
        let chain = test_chain();
        let checkpoint = EventCheckpoint::from_chain(&chain)
            .expect("checkpoint creation");

        assert!(checkpoint.verify_chain(&chain).is_ok());
    }

    #[test]
    fn checkpoint_hash_is_deterministic() {
        let chain = test_chain();
        let checkpoint = EventCheckpoint::from_chain(&chain)
            .expect("checkpoint creation");

        assert_eq!(
            checkpoint_hash(&checkpoint),
            checkpoint_hash(&checkpoint)
        );
    }
}
