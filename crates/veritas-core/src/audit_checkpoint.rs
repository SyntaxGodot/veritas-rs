use serde::{Deserialize, Serialize};

use crate::audit_chain::{AuditChain, AUDIT_CHAIN_VERSION};

pub const AUDIT_CHECKPOINT_VERSION: u32 = 1;
const CHECKPOINT_DOMAIN: &[u8] = b"VERITAS-RS:AUDIT-CHECKPOINT:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    version: u32,
    chain_version: u32,
    entry_count: u64,
    latest_sequence: Option<u64>,
    chain_head: String,
    checkpoint_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditCheckpointError {
    UnsupportedCheckpointVersion(u32),
    UnsupportedChainVersion(u32),
    InvalidCheckpointHash,
    InvalidEntryCount,
    InvalidLatestSequence,
    ChainVerificationFailed(String),
    ChainHeadMismatch,
    EntryCountMismatch,
    Serialization(String),
}

impl std::fmt::Display for AuditCheckpointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedCheckpointVersion(version) => {
                write!(formatter, "unsupported checkpoint version: {version}")
            }
            Self::UnsupportedChainVersion(version) => {
                write!(formatter, "unsupported chain version: {version}")
            }
            Self::InvalidCheckpointHash => {
                write!(formatter, "checkpoint hash is invalid")
            }
            Self::InvalidEntryCount => {
                write!(formatter, "checkpoint entry count is invalid")
            }
            Self::InvalidLatestSequence => {
                write!(formatter, "checkpoint latest sequence is invalid")
            }
            Self::ChainVerificationFailed(message) => {
                write!(formatter, "audit chain verification failed: {message}")
            }
            Self::ChainHeadMismatch => {
                write!(formatter, "audit chain head does not match checkpoint")
            }
            Self::EntryCountMismatch => {
                write!(formatter, "audit chain entry count does not match checkpoint")
            }
            Self::Serialization(message) => {
                write!(formatter, "checkpoint serialization failed: {message}")
            }
        }
    }
}

impl std::error::Error for AuditCheckpointError {}

impl AuditCheckpoint {
    pub fn create(chain: &AuditChain) -> Result<Self, AuditCheckpointError> {
        chain
            .verify()
            .map_err(|error| {
                AuditCheckpointError::ChainVerificationFailed(error.to_string())
            })?;

        let entry_count = u64::try_from(chain.len())
            .map_err(|_| AuditCheckpointError::InvalidEntryCount)?;

        let latest_sequence = entry_count.checked_sub(1);

        let mut checkpoint = Self {
            version: AUDIT_CHECKPOINT_VERSION,
            chain_version: chain.version(),
            entry_count,
            latest_sequence,
            chain_head: chain.latest_hash(),
            checkpoint_hash: String::new(),
        };

        checkpoint.checkpoint_hash = checkpoint.calculate_hash()?;

        Ok(checkpoint)
    }

    pub fn validate(&self) -> Result<(), AuditCheckpointError> {
        if self.version != AUDIT_CHECKPOINT_VERSION {
            return Err(
                AuditCheckpointError::UnsupportedCheckpointVersion(self.version)
            );
        }

        if self.chain_version != AUDIT_CHAIN_VERSION {
            return Err(
                AuditCheckpointError::UnsupportedChainVersion(self.chain_version)
            );
        }

        let expected_sequence = self.entry_count.checked_sub(1);

        if self.latest_sequence != expected_sequence {
            return Err(AuditCheckpointError::InvalidLatestSequence);
        }

        if self.chain_head.len() != 64
            || !self.chain_head.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(AuditCheckpointError::InvalidCheckpointHash);
        }

        let expected_hash = self.calculate_hash()?;

        if expected_hash != self.checkpoint_hash {
            return Err(AuditCheckpointError::InvalidCheckpointHash);
        }

        Ok(())
    }

    pub fn verify_chain(
        &self,
        chain: &AuditChain,
    ) -> Result<(), AuditCheckpointError> {
        self.validate()?;

        chain
            .verify()
            .map_err(|error| {
                AuditCheckpointError::ChainVerificationFailed(error.to_string())
            })?;

        if chain.version() != self.chain_version {
            return Err(
                AuditCheckpointError::UnsupportedChainVersion(chain.version())
            );
        }

        let actual_count = u64::try_from(chain.len())
            .map_err(|_| AuditCheckpointError::EntryCountMismatch)?;

        if actual_count != self.entry_count {
            return Err(AuditCheckpointError::EntryCountMismatch);
        }

        if chain.latest_hash() != self.chain_head {
            return Err(AuditCheckpointError::ChainHeadMismatch);
        }

        Ok(())
    }

    fn calculate_hash(&self) -> Result<String, AuditCheckpointError> {
        let mut hasher = blake3::Hasher::new();

        hasher.update(CHECKPOINT_DOMAIN);
        hasher.update(&self.version.to_be_bytes());
        hasher.update(&self.chain_version.to_be_bytes());
        hasher.update(&self.entry_count.to_be_bytes());

        match self.latest_sequence {
            Some(sequence) => {
                hasher.update(&[1]);
                hasher.update(&sequence.to_be_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(&(self.chain_head.len() as u64).to_be_bytes());
        hasher.update(self.chain_head.as_bytes());

        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn chain_version(&self) -> u32 {
        self.chain_version
    }

    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }

    pub fn latest_sequence(&self) -> Option<u64> {
        self.latest_sequence
    }

    pub fn chain_head(&self) -> &str {
        &self.chain_head
    }

    pub fn checkpoint_hash(&self) -> &str {
        &self.checkpoint_hash
    }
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
        TrustAuditEvent,
        TrustAuditOutcome,
    };
    use crate::trusted_signer_registry::TrustLevel;

    fn sample_event(id: &str, seed: u8) -> TrustAuditEvent {
        let fingerprint =
            fingerprint_public_key(KeyAlgorithm::Ed25519, &[seed; 32])
                .unwrap();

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
        .unwrap()
    }

    fn populated_chain() -> AuditChain {
        let mut chain = AuditChain::new();
        chain.append(sample_event("checkpoint-1", 91)).unwrap();
        chain.append(sample_event("checkpoint-2", 92)).unwrap();
        chain
    }

    #[test]
    fn creates_checkpoint_for_empty_chain() {
        let chain = AuditChain::new();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        assert_eq!(checkpoint.entry_count(), 0);
        assert_eq!(checkpoint.latest_sequence(), None);
        assert!(checkpoint.validate().is_ok());
        assert!(checkpoint.verify_chain(&chain).is_ok());
    }

    #[test]
    fn creates_checkpoint_for_populated_chain() {
        let chain = populated_chain();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        assert_eq!(checkpoint.entry_count(), 2);
        assert_eq!(checkpoint.latest_sequence(), Some(1));
        assert_eq!(checkpoint.chain_head(), chain.latest_hash());
    }

    #[test]
    fn checkpoint_verifies_matching_chain() {
        let chain = populated_chain();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        assert!(checkpoint.verify_chain(&chain).is_ok());
    }

    #[test]
    fn checkpoint_rejects_different_chain_head() {
        let original = populated_chain();
        let checkpoint = AuditCheckpoint::create(&original).unwrap();

        let mut altered = AuditChain::new();
        altered.append(sample_event("different-event-1", 93)).unwrap();
        altered.append(sample_event("different-event-2", 94)).unwrap();

        assert_eq!(
            checkpoint.verify_chain(&altered),
            Err(AuditCheckpointError::ChainHeadMismatch)
        );
    }

    #[test]
    fn checkpoint_rejects_different_entry_count() {
        let original = populated_chain();
        let checkpoint = AuditCheckpoint::create(&original).unwrap();

        let mut shorter = AuditChain::new();
        shorter.append(sample_event("short-chain", 95)).unwrap();

        assert_eq!(
            checkpoint.verify_chain(&shorter),
            Err(AuditCheckpointError::EntryCountMismatch)
        );
    }

    #[test]
    fn checkpoint_serialization_round_trip() {
        let chain = populated_chain();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        let bytes = serde_json::to_vec(&checkpoint).unwrap();
        let restored: AuditCheckpoint = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(restored, checkpoint);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn detects_modified_checkpoint_head() {
        let chain = populated_chain();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        let mut value = serde_json::to_value(&checkpoint).unwrap();
        value["chain_head"] = serde_json::json!("ab".repeat(32));

        let modified: AuditCheckpoint = serde_json::from_value(value).unwrap();

        assert_eq!(
            modified.validate(),
            Err(AuditCheckpointError::InvalidCheckpointHash)
        );
    }

    #[test]
    fn detects_modified_entry_count() {
        let chain = populated_chain();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        let mut value = serde_json::to_value(&checkpoint).unwrap();
        value["entry_count"] = serde_json::json!(999);

        let modified: AuditCheckpoint = serde_json::from_value(value).unwrap();

        assert_eq!(
            modified.validate(),
            Err(AuditCheckpointError::InvalidCheckpointHash)
        );
    }
}
