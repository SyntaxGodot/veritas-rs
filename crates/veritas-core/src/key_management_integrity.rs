//! Integrity verification for persisted key-management snapshots.

use serde::{Deserialize, Serialize};

use crate::KeyManagementSnapshot;

/// Domain separator for key-management snapshot integrity digests.
const SNAPSHOT_DOMAIN: &[u8] =
    b"VERITAS-RS:KEY-MANAGEMENT-SNAPSHOT:v1\0";

/// Current integrity record schema version.
pub const SNAPSHOT_INTEGRITY_VERSION: u32 = 1;

/// A digest identifying the contents of a key-management snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotIntegrity {
    /// Integrity record version.
    pub schema_version: u32,

    /// BLAKE3 digest encoded as lowercase hexadecimal.
    pub digest: String,
}

/// Errors produced during snapshot integrity verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotIntegrityError {
    /// Snapshot serialization failed.
    Serialization(String),

    /// Integrity record version is unsupported.
    UnsupportedVersion(u32),

    /// Digest has an invalid hexadecimal representation.
    InvalidDigest,

    /// Snapshot contents do not match the expected digest.
    DigestMismatch,
}

impl SnapshotIntegrity {
    /// Computes an integrity record for a snapshot.
    pub fn calculate(
        snapshot: &KeyManagementSnapshot,
    ) -> Result<Self, SnapshotIntegrityError> {
        snapshot
            .validate()
            .map_err(|error| {
                SnapshotIntegrityError::Serialization(format!("{error:?}"))
            })?;

        let bytes = serde_json::to_vec(snapshot)
            .map_err(|error| {
                SnapshotIntegrityError::Serialization(error.to_string())
            })?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(SNAPSHOT_DOMAIN);
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);

        Ok(Self {
            schema_version: SNAPSHOT_INTEGRITY_VERSION,
            digest: hasher.finalize().to_hex().to_string(),
        })
    }

    /// Verifies a snapshot against this integrity record.
    pub fn verify(
        &self,
        snapshot: &KeyManagementSnapshot,
    ) -> Result<(), SnapshotIntegrityError> {
        if self.schema_version != SNAPSHOT_INTEGRITY_VERSION {
            return Err(
                SnapshotIntegrityError::UnsupportedVersion(
                    self.schema_version,
                ),
            );
        }

        if self.digest.len() != 64
            || !self.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(SnapshotIntegrityError::InvalidDigest);
        }

        let expected = Self::calculate(snapshot)?;

        let expected_bytes = decode_hex(&expected.digest)?;
        let actual_bytes = decode_hex(&self.digest)?;

        if expected_bytes != actual_bytes {
            return Err(SnapshotIntegrityError::DigestMismatch);
        }

        Ok(())
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, SnapshotIntegrityError> {
    if value.len() % 2 != 0 {
        return Err(SnapshotIntegrityError::InvalidDigest);
    }

    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|_| SnapshotIntegrityError::InvalidDigest)
        })
        .collect()
}
