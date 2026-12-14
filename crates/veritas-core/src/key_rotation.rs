//! Auditable signing-key rotation history.

use serde::{Deserialize, Serialize};

use crate::{TrustedKeyError, TrustedKeyRegistry};

/// Current key-rotation schema version.
pub const KEY_ROTATION_SCHEMA_VERSION: u32 = 1;

/// Record describing one signing-key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationRecord {
    /// Rotation sequence, starting at zero.
    pub sequence: u64,

    /// Identifier of the previous signing key.
    pub previous_signer_id: String,

    /// Identifier of the replacement signing key.
    pub replacement_signer_id: String,

    /// Rotation effective time in Unix milliseconds.
    pub effective_at_ms: u64,

    /// Human-readable reason for the rotation.
    pub reason: String,
}

/// Errors produced by key-rotation operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRotationError {
    /// A signer identifier is empty.
    EmptySignerId,

    /// A key cannot be rotated into itself.
    IdenticalKeys,

    /// A required key is unknown or inactive.
    UntrustedKey(TrustedKeyError),

    /// Rotation sequence is invalid.
    InvalidSequence,

    /// Rotation timestamp is earlier than the previous rotation.
    NonMonotonicTimestamp,

    /// Rotation reason is empty.
    EmptyReason,

    /// Rotation history contains inconsistent metadata.
    InvalidHistory,
}

/// Append-only key-rotation history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationLog {
    /// Rotation schema version.
    pub schema_version: u32,

    /// Ordered rotation records.
    records: Vec<KeyRotationRecord>,
}

impl Default for KeyRotationLog {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyRotationLog {
    /// Creates an empty rotation log.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: KEY_ROTATION_SCHEMA_VERSION,
            records: Vec::new(),
        }
    }

    /// Appends a rotation after checking both keys are active.
    ///
    /// This method records the transition but does not revoke the
    /// previous key. Revocation remains an explicit registry operation.
    pub fn record_rotation(
        &mut self,
        registry: &TrustedKeyRegistry,
        previous_signer_id: impl Into<String>,
        replacement_signer_id: impl Into<String>,
        effective_at_ms: u64,
        reason: impl Into<String>,
    ) -> Result<&KeyRotationRecord, KeyRotationError> {
        let previous_signer_id = previous_signer_id.into();
        let replacement_signer_id = replacement_signer_id.into();
        let reason = reason.into();

        if previous_signer_id.trim().is_empty()
            || replacement_signer_id.trim().is_empty()
        {
            return Err(KeyRotationError::EmptySignerId);
        }

        if previous_signer_id == replacement_signer_id {
            return Err(KeyRotationError::IdenticalKeys);
        }

        if reason.trim().is_empty() {
            return Err(KeyRotationError::EmptyReason);
        }

        registry
            .get_active_key(&previous_signer_id)
            .map_err(KeyRotationError::UntrustedKey)?;

        registry
            .get_active_key(&replacement_signer_id)
            .map_err(KeyRotationError::UntrustedKey)?;

        if let Some(last) = self.records.last() {
            if effective_at_ms < last.effective_at_ms {
                return Err(KeyRotationError::NonMonotonicTimestamp);
            }

            if last.replacement_signer_id != previous_signer_id {
                return Err(KeyRotationError::InvalidHistory);
            }
        }

        let sequence = u64::try_from(self.records.len())
            .map_err(|_| KeyRotationError::InvalidSequence)?;

        self.records.push(KeyRotationRecord {
            sequence,
            previous_signer_id,
            replacement_signer_id,
            effective_at_ms,
            reason,
        });

        self.records
            .last()
            .ok_or(KeyRotationError::InvalidHistory)
    }

    /// Returns all recorded rotations.
    #[must_use]
    pub fn records(&self) -> &[KeyRotationRecord] {
        &self.records
    }

    /// Returns the number of recorded rotations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns whether the rotation log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns the latest replacement signer, if a rotation exists.
    #[must_use]
    pub fn current_rotation_signer(&self) -> Option<&str> {
        self.records
            .last()
            .map(|record| record.replacement_signer_id.as_str())
    }

    /// Validates the structure and ordering of the rotation history.
    pub fn validate(&self) -> Result<(), KeyRotationError> {
        if self.schema_version != KEY_ROTATION_SCHEMA_VERSION {
            return Err(KeyRotationError::InvalidHistory);
        }

        for (index, record) in self.records.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .map_err(|_| KeyRotationError::InvalidSequence)?;

            if record.sequence != expected_sequence {
                return Err(KeyRotationError::InvalidSequence);
            }

            if record.previous_signer_id.trim().is_empty()
                || record.replacement_signer_id.trim().is_empty()
            {
                return Err(KeyRotationError::EmptySignerId);
            }

            if record.previous_signer_id == record.replacement_signer_id {
                return Err(KeyRotationError::IdenticalKeys);
            }

            if record.reason.trim().is_empty() {
                return Err(KeyRotationError::EmptyReason);
            }

            if index > 0 {
                let previous = &self.records[index - 1];

                if record.effective_at_ms < previous.effective_at_ms {
                    return Err(KeyRotationError::NonMonotonicTimestamp);
                }

                if previous.replacement_signer_id != record.previous_signer_id {
                    return Err(KeyRotationError::InvalidHistory);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> TrustedKeyRegistry {
        let mut registry = TrustedKeyRegistry::new();

        registry
            .register("key-a", [1_u8; 32], 100)
            .expect("register key A");

        registry
            .register("key-b", [2_u8; 32], 100)
            .expect("register key B");

        registry
            .register("key-c", [3_u8; 32], 100)
            .expect("register key C");

        registry
    }

    #[test]
    fn records_valid_rotation() {
        let registry = registry();
        let mut log = KeyRotationLog::new();

        let record = log
            .record_rotation(
                &registry,
                "key-a",
                "key-b",
                200,
                "scheduled key renewal",
            )
            .expect("record rotation");

        assert_eq!(record.sequence, 0);
        assert_eq!(record.previous_signer_id, "key-a");
        assert_eq!(record.replacement_signer_id, "key-b");
        assert!(log.validate().is_ok());
    }

    #[test]
    fn rejects_rotation_to_same_key() {
        let registry = registry();
        let mut log = KeyRotationLog::new();

        assert_eq!(
            log.record_rotation(
                &registry,
                "key-a",
                "key-a",
                200,
                "renewal",
            ),
            Err(KeyRotationError::IdenticalKeys)
        );
    }

    #[test]
    fn rejects_unknown_replacement_key() {
        let registry = registry();
        let mut log = KeyRotationLog::new();

        assert!(matches!(
            log.record_rotation(
                &registry,
                "key-a",
                "unknown-key",
                200,
                "renewal",
            ),
            Err(KeyRotationError::UntrustedKey(
                TrustedKeyError::UnknownSigner
            ))
        ));
    }

    #[test]
    fn records_chained_rotations() {
        let registry = registry();
        let mut log = KeyRotationLog::new();

        log.record_rotation(
            &registry,
            "key-a",
            "key-b",
            200,
            "first renewal",
        )
        .expect("first rotation");

        log.record_rotation(
            &registry,
            "key-b",
            "key-c",
            300,
            "second renewal",
        )
        .expect("second rotation");

        assert_eq!(log.len(), 2);
        assert_eq!(log.current_rotation_signer(), Some("key-c"));
        assert!(log.validate().is_ok());
    }

    #[test]
    fn rejects_disconnected_rotation_history() {
        let registry = registry();
        let mut log = KeyRotationLog::new();

        log.record_rotation(
            &registry,
            "key-a",
            "key-b",
            200,
            "first renewal",
        )
        .expect("first rotation");

        assert_eq!(
            log.record_rotation(
                &registry,
                "key-c",
                "key-a",
                300,
                "disconnected renewal",
            ),
            Err(KeyRotationError::InvalidHistory)
        );
    }
}
