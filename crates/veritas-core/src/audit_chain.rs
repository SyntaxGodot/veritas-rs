use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::trust_audit_event::TrustAuditEvent;

pub const AUDIT_CHAIN_VERSION: u32 = 1;

const CHAIN_DOMAIN: &[u8] = b"VERITAS-RS:AUDIT-CHAIN:";
const GENESIS_DOMAIN: &[u8] = b"VERITAS-RS:AUDIT-GENESIS:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEntry {
    sequence: u64,
    previous_hash: String,
    event: TrustAuditEvent,
    entry_hash: String,
}

impl AuditChainEntry {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    pub fn event(&self) -> &TrustAuditEvent {
        &self.event
    }

    pub fn entry_hash(&self) -> &str {
        &self.entry_hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChain {
    version: u32,
    entries: Vec<AuditChainEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditChainError {
    UnsupportedVersion(u32),
    InvalidEvent(String),
    InvalidSequence {
        expected: u64,
        actual: u64,
    },
    InvalidPreviousHash {
        sequence: u64,
    },
    InvalidEntryHash {
        sequence: u64,
    },
    Serialization(String),
    SequenceOverflow,
}

impl std::fmt::Display for AuditChainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported audit chain version: {version}")
            }
            Self::InvalidEvent(message) => {
                write!(formatter, "invalid audit event: {message}")
            }
            Self::InvalidSequence { expected, actual } => {
                write!(
                    formatter,
                    "invalid sequence: expected {expected}, got {actual}"
                )
            }
            Self::InvalidPreviousHash { sequence } => {
                write!(formatter, "invalid previous hash at sequence {sequence}")
            }
            Self::InvalidEntryHash { sequence } => {
                write!(formatter, "invalid entry hash at sequence {sequence}")
            }
            Self::Serialization(message) => {
                write!(formatter, "audit serialization failed: {message}")
            }
            Self::SequenceOverflow => {
                write!(formatter, "audit sequence number overflow")
            }
        }
    }
}

impl std::error::Error for AuditChainError {}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            version: AUDIT_CHAIN_VERSION,
            entries: Vec::new(),
        }
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn entries(&self) -> &[AuditChainEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn latest_hash(&self) -> String {
        self.entries
            .last()
            .map(|entry| entry.entry_hash.clone())
            .unwrap_or_else(genesis_hash)
    }

    pub fn append(
        &mut self,
        event: TrustAuditEvent,
    ) -> Result<&AuditChainEntry, AuditChainError> {
        event
            .validate()
            .map_err(|error| AuditChainError::InvalidEvent(error.to_string()))?;

        let sequence = u64::try_from(self.entries.len())
            .map_err(|_| AuditChainError::SequenceOverflow)?;

        let previous_hash = self.latest_hash();
        let entry_hash = calculate_entry_hash(
            sequence,
            &previous_hash,
            &event,
        )?;

        self.entries.push(AuditChainEntry {
            sequence,
            previous_hash,
            event,
            entry_hash,
        });

        Ok(self.entries.last().expect("entry was just appended"))
    }

    pub fn verify(&self) -> Result<(), AuditChainError> {
        if self.version != AUDIT_CHAIN_VERSION {
            return Err(AuditChainError::UnsupportedVersion(self.version));
        }

        let mut expected_previous_hash = genesis_hash();

        for (index, entry) in self.entries.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .map_err(|_| AuditChainError::SequenceOverflow)?;

            if entry.sequence != expected_sequence {
                return Err(AuditChainError::InvalidSequence {
                    expected: expected_sequence,
                    actual: entry.sequence,
                });
            }

            if entry.previous_hash != expected_previous_hash {
                return Err(AuditChainError::InvalidPreviousHash {
                    sequence: entry.sequence,
                });
            }

            entry
                .event
                .validate()
                .map_err(|error| AuditChainError::InvalidEvent(error.to_string()))?;

            let calculated = calculate_entry_hash(
                entry.sequence,
                &entry.previous_hash,
                &entry.event,
            )?;

            if calculated != entry.entry_hash {
                return Err(AuditChainError::InvalidEntryHash {
                    sequence: entry.sequence,
                });
            }

            expected_previous_hash = entry.entry_hash.clone();
        }

        Ok(())
    }

    pub fn from_entries(
        version: u32,
        entries: Vec<AuditChainEntry>,
    ) -> Result<Self, AuditChainError> {
        let chain = Self { version, entries };
        chain.verify()?;
        Ok(chain)
    }
}

fn genesis_hash() -> String {
    let mut hasher = Hasher::new();
    hasher.update(GENESIS_DOMAIN);
    hasher.update(&AUDIT_CHAIN_VERSION.to_be_bytes());
    hasher.finalize().to_hex().to_string()
}

fn calculate_entry_hash(
    sequence: u64,
    previous_hash: &str,
    event: &TrustAuditEvent,
) -> Result<String, AuditChainError> {
    let event_bytes = serde_json::to_vec(event)
        .map_err(|error| AuditChainError::Serialization(error.to_string()))?;

    let mut hasher = Hasher::new();

    hasher.update(CHAIN_DOMAIN);
    hasher.update(&AUDIT_CHAIN_VERSION.to_be_bytes());
    hasher.update(&sequence.to_be_bytes());

    hasher.update(&(previous_hash.len() as u64).to_be_bytes());
    hasher.update(previous_hash.as_bytes());

    hasher.update(&(event_bytes.len() as u64).to_be_bytes());
    hasher.update(&event_bytes);

    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_fingerprint::{
        fingerprint_public_key,
        KeyAlgorithm,
    };
    use crate::trust_audit_event::{
        TrustAuditAction,
        TrustAuditDetail,
        TrustAuditOutcome,
    };
    use crate::trusted_signer_registry::TrustLevel;

    fn event(id: &str, seed: u8) -> TrustAuditEvent {
        let fingerprint =
            fingerprint_public_key(KeyAlgorithm::Ed25519, &[seed; 32])
                .expect("fingerprint should be valid");

        TrustAuditEvent::new(
            id,
            1_800_000_000_000,
            TrustAuditAction::SignerRegistered,
            TrustAuditOutcome::Success,
            fingerprint,
            TrustAuditDetail::registry_change(
                None,
                Some(TrustLevel::Trusted),
            ),
        )
        .expect("event should be valid")
    }

    #[test]
    fn new_chain_is_empty_and_valid() {
        let chain = AuditChain::new();

        assert!(chain.is_empty());
        assert_eq!(chain.version(), AUDIT_CHAIN_VERSION);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn appending_event_creates_first_entry() {
        let mut chain = AuditChain::new();

        let entry = chain.append(event("event-1", 1)).unwrap();

        assert_eq!(entry.sequence(), 0);
        assert_eq!(chain.len(), 1);
        assert!(chain.verify().is_ok());
    }

    #[test]
    fn entries_are_linked() {
        let mut chain = AuditChain::new();

        chain.append(event("event-1", 2)).unwrap();
        chain.append(event("event-2", 3)).unwrap();

        assert_eq!(
            chain.entries()[1].previous_hash(),
            chain.entries()[0].entry_hash()
        );

        assert!(chain.verify().is_ok());
    }

    #[test]
    fn latest_hash_changes_after_append() {
        let mut chain = AuditChain::new();
        let initial = chain.latest_hash();

        chain.append(event("event-1", 4)).unwrap();

        assert_ne!(chain.latest_hash(), initial);
    }

    #[test]
    fn empty_chain_has_deterministic_genesis_hash() {
        let first = AuditChain::new();
        let second = AuditChain::new();

        assert_eq!(first.latest_hash(), second.latest_hash());
    }

    #[test]
    fn serialized_chain_round_trip_is_valid() {
        let mut chain = AuditChain::new();

        chain.append(event("event-1", 5)).unwrap();
        chain.append(event("event-2", 6)).unwrap();

        let bytes =
            serde_json::to_vec(&chain).expect("serialization should succeed");

        let restored: AuditChain =
            serde_json::from_slice(&bytes)
                .expect("deserialization should succeed");

        assert_eq!(restored, chain);
        assert!(restored.verify().is_ok());
    }
}
