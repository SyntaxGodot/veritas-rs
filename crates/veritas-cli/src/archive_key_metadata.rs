use serde::{Deserialize, Serialize};

/// Lifecycle state of an archive-signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKeyStatus {
    /// Key is permitted for verification.
    Active,

    /// Key is temporarily disabled.
    Suspended,

    /// Key must no longer be trusted.
    Revoked,

    /// Key has reached the end of its validity period.
    Expired,
}

/// Public metadata describing an archive-signing key.
///
/// This structure must never contain private or secret key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveKeyMetadata {
    /// Stable identifier used by the trust policy.
    pub key_id: String,

    /// Canonical signature algorithm identifier.
    pub algorithm_id: String,

    /// Fingerprint of the encoded public key.
    pub public_key_fingerprint: String,

    /// Public-key strength in bits, as declared by the key registry.
    pub key_strength_bits: u16,

    /// Current lifecycle state.
    pub status: ArchiveKeyStatus,

    /// Unix timestamp when the key record was created.
    pub created_at_unix: i64,

    /// Optional timestamp when the key becomes valid.
    pub valid_from_unix: Option<i64>,

    /// Optional timestamp when the key ceases to be valid.
    pub valid_until_unix: Option<i64>,

    /// Optional human-readable owner or organization identifier.
    pub owner: Option<String>,

    /// Optional descriptive note.
    pub description: Option<String>,
}

/// Errors detected while validating key metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveKeyMetadataError {
    /// Key identifier is malformed.
    InvalidKeyId,

    /// Algorithm identifier is malformed.
    InvalidAlgorithmId,

    /// Fingerprint is malformed.
    InvalidFingerprint,

    /// Key strength is zero.
    InvalidKeyStrength,

    /// Creation timestamp is negative.
    InvalidCreationTimestamp,

    /// Validity interval is inconsistent.
    InvalidValidityInterval,

    /// Optional owner or description exceeds its permitted size.
    OptionalFieldTooLong,

    /// The key is not currently eligible for use.
    KeyNotUsable,
}

impl ArchiveKeyMetadata {
    /// Maximum accepted length for optional descriptive fields.
    pub const MAX_OPTIONAL_FIELD_LENGTH: usize = 512;

    /// Validates the structural consistency of this metadata.
    ///
    /// This does not prove that the fingerprint corresponds to an actual
    /// public key. That check belongs to the key-loading and verification
    /// implementation.
    pub fn validate(&self) -> Result<(), ArchiveKeyMetadataError> {
        if !valid_identifier(&self.key_id) {
            return Err(ArchiveKeyMetadataError::InvalidKeyId);
        }

        if !valid_identifier(&self.algorithm_id) {
            return Err(ArchiveKeyMetadataError::InvalidAlgorithmId);
        }

        if !valid_fingerprint(&self.public_key_fingerprint) {
            return Err(ArchiveKeyMetadataError::InvalidFingerprint);
        }

        if self.key_strength_bits == 0 {
            return Err(ArchiveKeyMetadataError::InvalidKeyStrength);
        }

        if self.created_at_unix < 0 {
            return Err(ArchiveKeyMetadataError::InvalidCreationTimestamp);
        }

        if let Some(start) = self.valid_from_unix {
            if start < 0 || start < self.created_at_unix {
                return Err(
                    ArchiveKeyMetadataError::InvalidValidityInterval
                );
            }
        }

        if let Some(end) = self.valid_until_unix {
            if end < 0 {
                return Err(
                    ArchiveKeyMetadataError::InvalidValidityInterval
                );
            }

            if let Some(start) = self.valid_from_unix {
                if end <= start {
                    return Err(
                        ArchiveKeyMetadataError::InvalidValidityInterval
                    );
                }
            } else if end <= self.created_at_unix {
                return Err(
                    ArchiveKeyMetadataError::InvalidValidityInterval
                );
            }
        }

        if self.owner.as_ref().is_some_and(|value| {
            value.len() > Self::MAX_OPTIONAL_FIELD_LENGTH
        }) || self.description.as_ref().is_some_and(|value| {
            value.len() > Self::MAX_OPTIONAL_FIELD_LENGTH
        }) {
            return Err(ArchiveKeyMetadataError::OptionalFieldTooLong);
        }

        Ok(())
    }

    /// Returns whether the key is eligible for use at a given Unix timestamp.
    ///
    /// The caller must separately verify the key's cryptographic material
    /// and trust status.
    pub fn is_usable_at(&self, timestamp: i64) -> bool {
        if self.validate().is_err() || timestamp < 0 {
            return false;
        }

        if self.status != ArchiveKeyStatus::Active {
            return false;
        }

        if let Some(start) = self.valid_from_unix {
            if timestamp < start {
                return false;
            }
        }

        if let Some(end) = self.valid_until_unix {
            if timestamp >= end {
                return false;
            }
        }

        true
    }

    /// Validates metadata and returns an error if the key is not usable.
    pub fn ensure_usable_at(
        &self,
        timestamp: i64,
    ) -> Result<(), ArchiveKeyMetadataError> {
        self.validate()?;

        if !self.is_usable_at(timestamp) {
            return Err(ArchiveKeyMetadataError::KeyNotUsable);
        }

        Ok(())
    }
}

/// Validates a stable ASCII identifier.
fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'_'
                || byte == b'.'
        })
}

/// Accepts a 64-character hexadecimal SHA-256 fingerprint.
///
/// Fingerprints are normalized to lowercase when created by the registry,
/// but validation accepts either hexadecimal letter case.
fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metadata() -> ArchiveKeyMetadata {
        ArchiveKeyMetadata {
            key_id: "research-key-001".to_owned(),
            algorithm_id: "ed25519".to_owned(),
            public_key_fingerprint:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            key_strength_bits: 256,
            status: ArchiveKeyStatus::Active,
            created_at_unix: 1_700_000_000,
            valid_from_unix: Some(1_700_000_100),
            valid_until_unix: Some(2_000_000_000),
            owner: Some("VERITAS Research".to_owned()),
            description: Some("Archive verification key".to_owned()),
        }
    }

    #[test]
    fn validates_well_formed_metadata() {
        assert!(sample_metadata().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_key_identifier() {
        let mut metadata = sample_metadata();
        metadata.key_id = "../outside".to_owned();

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidKeyId)
        );
    }

    #[test]
    fn rejects_invalid_algorithm_identifier() {
        let mut metadata = sample_metadata();
        metadata.algorithm_id = String::new();

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidAlgorithmId)
        );
    }

    #[test]
    fn rejects_malformed_fingerprint() {
        let mut metadata = sample_metadata();
        metadata.public_key_fingerprint = "not-a-fingerprint".to_owned();

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidFingerprint)
        );
    }

    #[test]
    fn rejects_zero_key_strength() {
        let mut metadata = sample_metadata();
        metadata.key_strength_bits = 0;

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidKeyStrength)
        );
    }

    #[test]
    fn rejects_negative_creation_timestamp() {
        let mut metadata = sample_metadata();
        metadata.created_at_unix = -1;

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidCreationTimestamp)
        );
    }

    #[test]
    fn rejects_inconsistent_validity_interval() {
        let mut metadata = sample_metadata();
        metadata.valid_from_unix = Some(1_900_000_000);
        metadata.valid_until_unix = Some(1_800_000_000);

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::InvalidValidityInterval)
        );
    }

    #[test]
    fn accepts_key_inside_validity_interval() {
        let metadata = sample_metadata();

        assert!(metadata.is_usable_at(1_800_000_000));
    }

    #[test]
    fn rejects_key_before_validity_interval() {
        let metadata = sample_metadata();

        assert!(!metadata.is_usable_at(1_700_000_050));
    }

    #[test]
    fn rejects_key_at_expiration_boundary() {
        let metadata = sample_metadata();

        assert!(!metadata.is_usable_at(2_000_000_000));
    }

    #[test]
    fn rejects_suspended_key() {
        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Suspended;

        assert!(!metadata.is_usable_at(1_800_000_000));
    }

    #[test]
    fn rejects_revoked_key() {
        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Revoked;

        assert!(!metadata.is_usable_at(1_800_000_000));
    }

    #[test]
    fn rejects_oversized_description() {
        let mut metadata = sample_metadata();
        metadata.description = Some(
            "x".repeat(ArchiveKeyMetadata::MAX_OPTIONAL_FIELD_LENGTH + 1)
        );

        assert_eq!(
            metadata.validate(),
            Err(ArchiveKeyMetadataError::OptionalFieldTooLong)
        );
    }

    #[test]
    fn serializes_and_deserializes_metadata() {
        let metadata = sample_metadata();

        let encoded = serde_json::to_string(&metadata).unwrap();
        let decoded: ArchiveKeyMetadata =
            serde_json::from_str(&encoded).unwrap();

        assert_eq!(metadata, decoded);
    }

    #[test]
    fn ensure_usable_at_returns_specific_error() {
        let mut metadata = sample_metadata();
        metadata.status = ArchiveKeyStatus::Revoked;

        assert_eq!(
            metadata.ensure_usable_at(1_800_000_000),
            Err(ArchiveKeyMetadataError::KeyNotUsable)
        );
    }
}
