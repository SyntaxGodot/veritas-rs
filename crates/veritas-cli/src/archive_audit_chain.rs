//! SHA-256 hash-linked audit chain for archive events.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::archive_audit_event::{
    ArchiveAuditEvent,
    AuditEventError,
};
use crate::archive_canonical::{
    canonical_serialize,
    CanonicalSerializationError,
};
use crate::archive_sha256::sha256_bytes;

/// Genesis marker used by the first audit entry.
pub const AUDIT_CHAIN_GENESIS: &str = "VERITAS-AUDIT-GENESIS-V1";

/// An audit event linked to the previous entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEntry {
    pub event: ArchiveAuditEvent,
    pub previous_hash: String,
    pub entry_hash: String,
}

/// Append-only audit chain representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ArchiveAuditChain {
    pub entries: Vec<AuditChainEntry>,
}

impl ArchiveAuditChain {
    /// Creates an empty audit chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the chain has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the hash of the most recent entry.
    pub fn head_hash(&self) -> &str {
        self.entries
            .last()
            .map(|entry| entry.entry_hash.as_str())
            .unwrap_or(AUDIT_CHAIN_GENESIS)
    }

    /// Appends a validated event to the chain.
    pub fn append(
        &mut self,
        event: ArchiveAuditEvent,
    ) -> Result<&AuditChainEntry, AuditChainError> {
        event.validate()?;

        let expected_sequence = self.entries.len() as u64 + 1;

        if event.sequence != expected_sequence {
            return Err(AuditChainError::InvalidSequence {
                expected: expected_sequence,
                actual: event.sequence,
            });
        }

        if self.entries.iter().any(|entry| {
            entry.event.event_id == event.event_id
        }) {
            return Err(AuditChainError::DuplicateEventId(
                event.event_id.clone(),
            ));
        }

        let previous_hash = self.head_hash().to_string();
        let entry_hash = calculate_entry_hash(&event, &previous_hash)?;

        self.entries.push(AuditChainEntry {
            event,
            previous_hash,
            entry_hash,
        });

        Ok(self.entries.last().expect("entry was just appended"))
    }

    /// Verifies all links and event hashes.
    pub fn verify(&self) -> Result<(), AuditChainError> {
        let mut expected_previous = AUDIT_CHAIN_GENESIS.to_string();

        for (index, entry) in self.entries.iter().enumerate() {
            entry.event.validate()?;

            let expected_sequence = index as u64 + 1;

            if entry.event.sequence != expected_sequence {
                return Err(AuditChainError::InvalidSequence {
                    expected: expected_sequence,
                    actual: entry.event.sequence,
                });
            }

            if entry.previous_hash != expected_previous {
                return Err(AuditChainError::PreviousHashMismatch {
                    sequence: expected_sequence,
                });
            }

            let calculated =
                calculate_entry_hash(&entry.event, &entry.previous_hash)?;

            if calculated != entry.entry_hash {
                return Err(AuditChainError::EntryHashMismatch {
                    sequence: expected_sequence,
                });
            }

            expected_previous = entry.entry_hash.clone();
        }

        Ok(())
    }
}

/// Calculates the deterministic hash of one audit entry.
pub fn calculate_entry_hash(
    event: &ArchiveAuditEvent,
    previous_hash: &str,
) -> Result<String, AuditChainError> {
    if previous_hash.trim().is_empty() {
        return Err(AuditChainError::EmptyPreviousHash);
    }

    let payload = serde_json::json!({
        "domain": "VERITAS-AUDIT-ENTRY-V1",
        "previous_hash": previous_hash,
        "event": event,
    });

    let canonical = canonical_serialize(&payload)?;
    Ok(encode_hex(&sha256_bytes(&canonical)))
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

/// Audit chain errors.
#[derive(Debug)]
pub enum AuditChainError {
    InvalidEvent(AuditEventError),
    CanonicalSerialization(CanonicalSerializationError),
    InvalidSequence {
        expected: u64,
        actual: u64,
    },
    PreviousHashMismatch {
        sequence: u64,
    },
    EntryHashMismatch {
        sequence: u64,
    },
    DuplicateEventId(String),
    EmptyPreviousHash,
}

impl From<AuditEventError> for AuditChainError {
    fn from(error: AuditEventError) -> Self {
        Self::InvalidEvent(error)
    }
}

impl From<CanonicalSerializationError> for AuditChainError {
    fn from(error: CanonicalSerializationError) -> Self {
        Self::CanonicalSerialization(error)
    }
}

impl fmt::Display for AuditChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvent(error) => {
                write!(formatter, "invalid audit event: {error}")
            }
            Self::CanonicalSerialization(error) => {
                write!(formatter, "canonical serialization failed: {error}")
            }
            Self::InvalidSequence { expected, actual } => {
                write!(
                    formatter,
                    "invalid audit sequence: expected {expected}, got {actual}"
                )
            }
            Self::PreviousHashMismatch { sequence } => {
                write!(
                    formatter,
                    "previous hash mismatch at sequence {sequence}"
                )
            }
            Self::EntryHashMismatch { sequence } => {
                write!(formatter, "entry hash mismatch at sequence {sequence}")
            }
            Self::DuplicateEventId(id) => {
                write!(formatter, "duplicate audit event ID: {id}")
            }
            Self::EmptyPreviousHash => {
                write!(formatter, "previous hash cannot be empty")
            }
        }
    }
}

impl std::error::Error for AuditChainError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_audit_event::{
        AuditAction,
        AuditActor,
    };

    fn event(sequence: u64, id: &str) -> ArchiveAuditEvent {
        ArchiveAuditEvent::new(
            id,
            sequence,
            1_800_000_000 + sequence,
            AuditActor {
                actor_id: "test-user".to_string(),
                actor_type: "user".to_string(),
            },
            AuditAction::ArchiveCreated,
            "archive-001",
            "Created archive",
        )
    }

    #[test]
    fn appends_and_verifies_events() {
        let mut chain = ArchiveAuditChain::new();

        chain.append(event(1, "event-1")).unwrap();
        chain.append(event(2, "event-2")).unwrap();

        assert_eq!(chain.len(), 2);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn first_entry_uses_genesis_marker() {
        let mut chain = ArchiveAuditChain::new();
        chain.append(event(1, "event-1")).unwrap();

        assert_eq!(
            chain.entries[0].previous_hash,
            AUDIT_CHAIN_GENESIS
        );
    }

    #[test]
    fn detects_modified_event() {
        let mut chain = ArchiveAuditChain::new();
        chain.append(event(1, "event-1")).unwrap();

        chain.entries[0].event.description =
            "modified description".to_string();

        assert!(matches!(
            chain.verify(),
            Err(AuditChainError::EntryHashMismatch { sequence: 1 })
        ));
    }

    #[test]
    fn detects_modified_previous_hash() {
        let mut chain = ArchiveAuditChain::new();
        chain.append(event(1, "event-1")).unwrap();

        chain.entries[0].previous_hash = "00".repeat(32);

        assert!(matches!(
            chain.verify(),
            Err(AuditChainError::PreviousHashMismatch { sequence: 1 })
        ));
    }

    #[test]
    fn rejects_invalid_sequence_on_append() {
        let mut chain = ArchiveAuditChain::new();

        let result = chain.append(event(2, "event-2"));

        assert!(matches!(
            result,
            Err(AuditChainError::InvalidSequence {
                expected: 1,
                actual: 2
            })
        ));
    }

    #[test]
    fn rejects_duplicate_event_ids() {
        let mut chain = ArchiveAuditChain::new();

        chain.append(event(1, "same-id")).unwrap();

        let result = chain.append(event(2, "same-id"));

        assert!(matches!(
            result,
            Err(AuditChainError::DuplicateEventId(_))
        ));
    }

    #[test]
    fn empty_chain_is_valid() {
        let chain = ArchiveAuditChain::new();

        assert!(chain.is_empty());
        assert!(chain.verify().is_ok());
        assert_eq!(chain.head_hash(), AUDIT_CHAIN_GENESIS);
    }

    #[test]
    fn serialization_preserves_chain() {
        let mut chain = ArchiveAuditChain::new();
        chain.append(event(1, "event-1")).unwrap();
        chain.append(event(2, "event-2")).unwrap();

        let json = serde_json::to_string(&chain).unwrap();
        let restored: ArchiveAuditChain =
            serde_json::from_str(&json).unwrap();

        assert_eq!(chain, restored);
        assert!(restored.verify().is_ok());
    }
}
