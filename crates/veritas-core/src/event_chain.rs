//! Tamper-evident cryptographic chaining for pipeline events.

use serde::{Deserialize, Serialize};

use crate::PipelineEvent;

/// Domain separator for VERITAS-RS event-chain hashes.
const EVENT_CHAIN_DOMAIN: &[u8] = b"VERITAS-RS:EVENT-CHAIN:v1\0";

/// A cryptographic hash represented as lowercase hexadecimal text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventHash(String);

impl EventHash {
    /// Creates a hash from its hexadecimal representation.
    ///
    /// This validates the representation's shape, not its authenticity.
    pub fn from_hex(value: String) -> Result<Self, EventChainError> {
        if value.len() != 64
            || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(EventChainError::InvalidHash);
        }

        Ok(Self(value.to_ascii_lowercase()))
    }

    /// Returns the hexadecimal hash representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An event together with its position in a hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainedEvent {
    /// Zero-based event sequence.
    pub sequence: u64,

    /// Hash of the preceding event, absent for the first event.
    pub previous_hash: Option<EventHash>,

    /// Event payload.
    pub event: PipelineEvent,

    /// Hash of this event and its chain context.
    pub hash: EventHash,
}

/// Errors produced by event-chain operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventChainError {
    /// Event serialization failed.
    Serialization(String),

    /// The supplied hash has an invalid hexadecimal representation.
    InvalidHash,

    /// Event sequence is not contiguous.
    InvalidSequence,

    /// Previous hash does not match the preceding event.
    PreviousHashMismatch,

    /// Current event hash does not match its recomputed value.
    HashMismatch,

    /// Event payload failed validation.
    InvalidEvent(String),
}

/// A tamper-evident sequence of pipeline events.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventChain {
    events: Vec<ChainedEvent>,
}

impl EventChain {
    /// Creates an empty event chain.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an event and calculates its cryptographic hash.
    ///
    /// # Errors
    ///
    /// Returns an error if the event is invalid or cannot be serialized.
    pub fn append(
        &mut self,
        event: PipelineEvent,
    ) -> Result<&ChainedEvent, EventChainError> {
        event
            .validate()
            .map_err(|error| EventChainError::InvalidEvent(
                format!("{error:?}")
            ))?;

        let expected_sequence = self.events.len() as u64;

        if event.sequence != expected_sequence {
            return Err(EventChainError::InvalidSequence);
        }

        if let Some(first) = self.events.first() {
            if first.event.experiment_id != event.experiment_id {
                return Err(EventChainError::InvalidEvent(
                    "Experiment identifier mismatch".to_string()
                ));
            }
        }

        let previous_hash = self.events.last().map(|entry| {
            entry.hash.clone()
        });

        let hash = Self::calculate_hash(
            previous_hash.as_ref(),
            &event,
        )?;

        self.events.push(ChainedEvent {
            sequence: expected_sequence,
            previous_hash,
            event,
            hash,
        });

        Ok(self.events.last().expect("event was just appended"))
    }

    /// Validates the complete event chain.
    ///
    /// # Errors
    ///
    /// Returns an error if a sequence, previous hash, event, or hash
    /// is inconsistent.
    pub fn verify(&self) -> Result<(), EventChainError> {
        for (index, entry) in self.events.iter().enumerate() {
            let expected_sequence = index as u64;

            if entry.sequence != expected_sequence
                || entry.event.sequence != expected_sequence
            {
                return Err(EventChainError::InvalidSequence);
            }

            entry.event.validate().map_err(|error| {
                EventChainError::InvalidEvent(format!("{error:?}"))
            })?;

            let expected_previous = if index == 0 {
                None
            } else {
                Some(self.events[index - 1].hash.clone())
            };

            if entry.previous_hash != expected_previous {
                return Err(EventChainError::PreviousHashMismatch);
            }

            if index > 0
                && entry.event.experiment_id
                    != self.events[0].event.experiment_id
            {
                return Err(EventChainError::InvalidEvent(
                    "Experiment identifier mismatch".to_string()
                ));
            }

            let expected_hash = Self::calculate_hash(
                entry.previous_hash.as_ref(),
                &entry.event,
            )?;

            if entry.hash != expected_hash {
                return Err(EventChainError::HashMismatch);
            }
        }

        Ok(())
    }

    /// Returns all chained events.
    #[must_use]
    pub fn events(&self) -> &[ChainedEvent] {
        &self.events
    }

    /// Returns the number of chained events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns whether the chain contains no events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    fn calculate_hash(
        previous_hash: Option<&EventHash>,
        event: &PipelineEvent,
    ) -> Result<EventHash, EventChainError> {
        let serialized = serde_json::to_vec(event)
            .map_err(|error| {
                EventChainError::Serialization(error.to_string())
            })?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(EVENT_CHAIN_DOMAIN);
        hasher.update(&event.schema_version.to_le_bytes());

        match previous_hash {
            Some(previous) => {
                hasher.update(&[1]);
                hasher.update(previous.as_str().as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(&(serialized.len() as u64).to_le_bytes());
        hasher.update(&serialized);

        Ok(EventHash(hasher.finalize().to_hex().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PipelineEventKind, VerificationStatus};

    fn event(sequence: u64) -> PipelineEvent {
        PipelineEvent::new(
            "experiment-chain-001",
            sequence,
            10_000 + sequence,
            if sequence == 0 {
                PipelineEventKind::PipelineStarted
            } else {
                PipelineEventKind::PipelineCompleted {
                    status: VerificationStatus::Passed,
                }
            },
        )
    }

    #[test]
    fn appends_and_verifies_events() {
        let mut chain = EventChain::new();

        chain.append(event(0)).expect("first event");
        chain.append(event(1)).expect("second event");

        assert_eq!(chain.len(), 2);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn rejects_non_contiguous_sequence() {
        let mut chain = EventChain::new();

        assert!(chain.append(event(0)).is_ok());

        assert_eq!(
            chain.append(event(2)).unwrap_err(),
            EventChainError::InvalidSequence
        );
    }

    #[test]
    fn detects_modified_event() {
        let mut chain = EventChain::new();

        chain.append(event(0)).expect("first event");

        chain.events[0].event.timestamp_ms += 1;

        assert_eq!(
            chain.verify(),
            Err(EventChainError::HashMismatch)
        );
    }

    #[test]
    fn rejects_invalid_hash_representation() {
        assert_eq!(
            EventHash::from_hex("not-a-hash".to_string()),
            Err(EventChainError::InvalidHash)
        );
    }
}
