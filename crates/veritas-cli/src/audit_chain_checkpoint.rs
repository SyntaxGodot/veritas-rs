//! Cryptographic checkpoints for the VERITAS-RS audit chain.
//!
//! A checkpoint commits to an audit sequence and its latest event hash.
//! Checkpoints must be stored or signed independently to provide protection
//! against an attacker who can rewrite the entire local audit history.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const AUDIT_CHECKPOINT_SCHEMA_VERSION: u32 = 1;
pub const AUDIT_CHECKPOINT_HASH_LENGTH: usize = 32;
pub const AUDIT_CHECKPOINT_DOMAIN: &[u8] = b"VERITAS-RS-AUDIT-CHECKPOINT-V1\0";

/// Cryptographic checkpoint for an audit event sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditChainCheckpoint {
    pub schema_version: u32,
    pub chain_id: String,
    pub sequence_number: u64,
    pub latest_event_hash: [u8; AUDIT_CHECKPOINT_HASH_LENGTH],
    pub previous_checkpoint_hash: Option<[u8; AUDIT_CHECKPOINT_HASH_LENGTH]>,
    pub created_at_unix: u64,
    pub checkpoint_hash: [u8; AUDIT_CHECKPOINT_HASH_LENGTH],
}

impl AuditChainCheckpoint {
    pub const MAX_CHAIN_ID_LENGTH: usize = 128;

    /// Creates a checkpoint and calculates its cryptographic commitment.
    pub fn new(
        chain_id: String,
        sequence_number: u64,
        latest_event_hash: [u8; AUDIT_CHECKPOINT_HASH_LENGTH],
        previous_checkpoint_hash: Option<[u8; AUDIT_CHECKPOINT_HASH_LENGTH]>,
        created_at_unix: u64,
    ) -> Result<Self, AuditCheckpointError> {
        let mut checkpoint = Self {
            schema_version: AUDIT_CHECKPOINT_SCHEMA_VERSION,
            chain_id,
            sequence_number,
            latest_event_hash,
            previous_checkpoint_hash,
            created_at_unix,
            checkpoint_hash: [0u8; AUDIT_CHECKPOINT_HASH_LENGTH],
        };

        checkpoint.validate_fields()?;
        checkpoint.checkpoint_hash = checkpoint.calculate_hash();

        Ok(checkpoint)
    }

    /// Recomputes the checkpoint hash from its committed fields.
    pub fn calculate_hash(&self) -> [u8; AUDIT_CHECKPOINT_HASH_LENGTH] {
        let mut hasher = Sha256::new();

        hasher.update(AUDIT_CHECKPOINT_DOMAIN);
        hasher.update(self.schema_version.to_be_bytes());

        update_length_prefixed(&mut hasher, self.chain_id.as_bytes());

        hasher.update(self.sequence_number.to_be_bytes());
        hasher.update(self.latest_event_hash);

        match self.previous_checkpoint_hash {
            Some(previous_hash) => {
                hasher.update([1u8]);
                hasher.update(previous_hash);
            }
            None => hasher.update([0u8]),
        }

        hasher.update(self.created_at_unix.to_be_bytes());

        hasher.finalize().into()
    }

    /// Validates fields and verifies the checkpoint commitment.
    pub fn validate(&self) -> Result<(), AuditCheckpointError> {
        self.validate_fields()?;

        let calculated = self.calculate_hash();

        if !constant_time_equal(&calculated, &self.checkpoint_hash) {
            return Err(AuditCheckpointError::CheckpointHashMismatch);
        }

        Ok(())
    }

    /// Checks continuity with an earlier checkpoint.
    pub fn validate_successor(
        &self,
        previous: &AuditChainCheckpoint,
    ) -> Result<(), AuditCheckpointError> {
        self.validate()?;
        previous.validate()?;

        if self.chain_id != previous.chain_id {
            return Err(AuditCheckpointError::ChainIdMismatch);
        }

        if self.sequence_number <= previous.sequence_number {
            return Err(AuditCheckpointError::NonIncreasingSequence {
                previous: previous.sequence_number,
                current: self.sequence_number,
            });
        }

        if self.previous_checkpoint_hash != Some(previous.checkpoint_hash) {
            return Err(AuditCheckpointError::PreviousCheckpointMismatch);
        }

        if self.created_at_unix < previous.created_at_unix {
            return Err(AuditCheckpointError::TimestampRegression);
        }

        Ok(())
    }

    /// Returns the checkpoint commitment as lowercase hexadecimal.
    pub fn checkpoint_hash_hex(&self) -> String {
        encode_hex(&self.checkpoint_hash)
    }

    fn validate_fields(&self) -> Result<(), AuditCheckpointError> {
        if self.schema_version != AUDIT_CHECKPOINT_SCHEMA_VERSION {
            return Err(AuditCheckpointError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.chain_id.is_empty()
            || self.chain_id.len() > Self::MAX_CHAIN_ID_LENGTH
            || self.chain_id.trim() != self.chain_id
            || self.chain_id.chars().any(char::is_control)
        {
            return Err(AuditCheckpointError::InvalidChainId);
        }

        if self.sequence_number == 0 {
            return Err(AuditCheckpointError::InvalidSequenceNumber);
        }

        if self.created_at_unix == 0 {
            return Err(AuditCheckpointError::InvalidTimestamp);
        }

        Ok(())
    }
}

/// Verifies a sequence of checkpoints in chronological order.
pub fn validate_checkpoint_sequence(
    checkpoints: &[AuditChainCheckpoint],
) -> Result<(), AuditCheckpointError> {
    if checkpoints.is_empty() {
        return Err(AuditCheckpointError::EmptyCheckpointSequence);
    }

    for checkpoint in checkpoints {
        checkpoint.validate()?;
    }

    if checkpoints[0].previous_checkpoint_hash.is_some() {
        return Err(AuditCheckpointError::UnexpectedInitialParent);
    }

    for pair in checkpoints.windows(2) {
        pair[1].validate_successor(&pair[0])?;
    }

    Ok(())
}

fn update_length_prefixed(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    let mut difference = 0u8;

    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }

    difference == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }

    result
}

/// Audit checkpoint construction and verification errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditCheckpointError {
    #[error("unsupported checkpoint schema version: {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("invalid audit chain identifier")]
    InvalidChainId,

    #[error("checkpoint sequence number must be greater than zero")]
    InvalidSequenceNumber,

    #[error("checkpoint timestamp must be greater than zero")]
    InvalidTimestamp,

    #[error("checkpoint hash does not match committed fields")]
    CheckpointHashMismatch,

    #[error("audit chain identifier differs between checkpoints")]
    ChainIdMismatch,

    #[error("checkpoint sequence is not increasing: previous {previous}, current {current}")]
    NonIncreasingSequence {
        previous: u64,
        current: u64,
    },

    #[error("previous checkpoint hash does not match")]
    PreviousCheckpointMismatch,

    #[error("checkpoint timestamp regresses")]
    TimestampRegression,

    #[error("checkpoint sequence is empty")]
    EmptyCheckpointSequence,

    #[error("initial checkpoint unexpectedly references a parent")]
    UnexpectedInitialParent,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(value: u8) -> [u8; AUDIT_CHECKPOINT_HASH_LENGTH] {
        [value; AUDIT_CHECKPOINT_HASH_LENGTH]
    }

    fn first_checkpoint() -> AuditChainCheckpoint {
        AuditChainCheckpoint::new(
            "main-audit-chain".to_owned(),
            1,
            hash(1),
            None,
            1_765_000_000,
        )
        .unwrap()
    }

    #[test]
    fn checkpoint_hash_is_deterministic() {
        let first = first_checkpoint();
        let second = first_checkpoint();

        assert_eq!(first.checkpoint_hash, second.checkpoint_hash);
        assert!(first.validate().is_ok());
    }

    #[test]
    fn modified_event_hash_invalidates_checkpoint() {
        let mut checkpoint = first_checkpoint();
        checkpoint.latest_event_hash[0] ^= 1;

        assert_eq!(
            checkpoint.validate(),
            Err(AuditCheckpointError::CheckpointHashMismatch)
        );
    }

    #[test]
    fn successor_checkpoint_preserves_chain_continuity() {
        let first = first_checkpoint();

        let second = AuditChainCheckpoint::new(
            first.chain_id.clone(),
            10,
            hash(2),
            Some(first.checkpoint_hash),
            1_765_000_100,
        )
        .unwrap();

        assert!(second.validate_successor(&first).is_ok());
    }

    #[test]
    fn wrong_parent_hash_is_rejected() {
        let first = first_checkpoint();

        let second = AuditChainCheckpoint::new(
            first.chain_id.clone(),
            2,
            hash(2),
            Some(hash(99)),
            1_765_000_100,
        )
        .unwrap();

        assert_eq!(
            second.validate_successor(&first),
            Err(AuditCheckpointError::PreviousCheckpointMismatch)
        );
    }

    #[test]
    fn sequence_regression_is_rejected() {
        let first = first_checkpoint();

        let second = AuditChainCheckpoint::new(
            first.chain_id.clone(),
            1,
            hash(2),
            Some(first.checkpoint_hash),
            1_765_000_100,
        )
        .unwrap();

        assert!(matches!(
            second.validate_successor(&first),
            Err(AuditCheckpointError::NonIncreasingSequence { .. })
        ));
    }

    #[test]
    fn chain_id_mismatch_is_rejected() {
        let first = first_checkpoint();

        let second = AuditChainCheckpoint::new(
            "another-chain".to_owned(),
            2,
            hash(2),
            Some(first.checkpoint_hash),
            1_765_000_100,
        )
        .unwrap();

        assert_eq!(
            second.validate_successor(&first),
            Err(AuditCheckpointError::ChainIdMismatch)
        );
    }

    #[test]
    fn checkpoint_sequence_is_validated() {
        let first = first_checkpoint();

        let second = AuditChainCheckpoint::new(
            first.chain_id.clone(),
            2,
            hash(2),
            Some(first.checkpoint_hash),
            1_765_000_100,
        )
        .unwrap();

        assert!(validate_checkpoint_sequence(&[first, second]).is_ok());
    }

    #[test]
    fn empty_checkpoint_sequence_is_rejected() {
        assert_eq!(
            validate_checkpoint_sequence(&[]),
            Err(AuditCheckpointError::EmptyCheckpointSequence)
        );
    }

    #[test]
    fn initial_checkpoint_cannot_have_parent() {
        let mut checkpoint = first_checkpoint();
        checkpoint.previous_checkpoint_hash = Some(hash(9));
        checkpoint.checkpoint_hash = checkpoint.calculate_hash();

        assert_eq!(
            validate_checkpoint_sequence(&[checkpoint]),
            Err(AuditCheckpointError::UnexpectedInitialParent)
        );
    }

    #[test]
    fn checkpoint_hash_hex_has_expected_length() {
        assert_eq!(first_checkpoint().checkpoint_hash_hex().len(), 64);
    }
}
