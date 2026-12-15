use crate::archive_cli_snapshot::ArchiveSnapshot;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Fingerprint algorithm identifier.
///
/// FNV-1a is a non-cryptographic hash. It detects ordinary changes but
/// must not be used as proof of authenticity or tamper resistance.
pub const FINGERPRINT_ALGORITHM: &str = "fnv1a-64";

const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

/// Fingerprint of a serialized archive snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFingerprint {
    pub algorithm: String,
    pub snapshot_id: String,
    pub digest: String,
    pub serialized_size: usize,
}

impl SnapshotFingerprint {
    /// Calculate a fingerprint from a snapshot.
    pub fn calculate(
        snapshot: &ArchiveSnapshot,
    ) -> Result<Self, FingerprintError> {
        let serialized = serde_json::to_vec(snapshot)
            .map_err(FingerprintError::Serialization)?;

        let digest = fnv1a_64(&serialized);

        Ok(Self {
            algorithm: FINGERPRINT_ALGORITHM.to_owned(),
            snapshot_id: snapshot.snapshot_id.clone(),
            digest: format!("{digest:016x}"),
            serialized_size: serialized.len(),
        })
    }

    /// Verify a snapshot against a previously calculated fingerprint.
    pub fn verify(
        &self,
        snapshot: &ArchiveSnapshot,
    ) -> Result<bool, FingerprintError> {
        if self.algorithm != FINGERPRINT_ALGORITHM {
            return Err(FingerprintError::UnsupportedAlgorithm(
                self.algorithm.clone(),
            ));
        }

        if self.snapshot_id != snapshot.snapshot_id {
            return Ok(false);
        }

        let current = Self::calculate(snapshot)?;

        Ok(self.digest == current.digest
            && self.serialized_size == current.serialized_size)
    }

    /// Return the digest as a string slice.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Errors raised during fingerprint calculation or verification.
#[derive(Debug)]
pub enum FingerprintError {
    Serialization(serde_json::Error),
    UnsupportedAlgorithm(String),
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(error) => {
                write!(formatter, "snapshot serialization failed: {error}")
            }
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(formatter, "unsupported fingerprint algorithm: {algorithm}")
            }
        }
    }
}

impl std::error::Error for FingerprintError {}

/// Compute the FNV-1a 64-bit hash.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;

    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }

    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveOutput,
        ArchiveStatus,
        ArchiveSummary,
    };

    fn sample_snapshot(id: &str, records: u64) -> ArchiveSnapshot {
        let output = ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary {
                records_discovered: records,
                records_valid: records,
                records_invalid: 0,
                generations_discovered: records,
                generation_gaps: 0,
            },
            Vec::new(),
        );

        ArchiveSnapshot::capture_at(id, 1_700_000_000, output).unwrap()
    }

    #[test]
    fn computes_known_fnv1a_value() {
        // FNV-1a 64-bit test vector for the empty byte sequence.
        assert_eq!(fnv1a_64(b""), 0xcbf29ce484222325);
    }

    #[test]
    fn produces_consistent_fingerprints() {
        let snapshot = sample_snapshot("snapshot-1", 10);

        let first = SnapshotFingerprint::calculate(&snapshot).unwrap();
        let second = SnapshotFingerprint::calculate(&snapshot).unwrap();

        assert_eq!(first, second);
        assert_eq!(first.algorithm, FINGERPRINT_ALGORITHM);
        assert_eq!(first.digest.len(), 16);
    }

    #[test]
    fn verifies_unchanged_snapshot() {
        let snapshot = sample_snapshot("snapshot-1", 10);
        let fingerprint = SnapshotFingerprint::calculate(&snapshot).unwrap();

        assert!(fingerprint.verify(&snapshot).unwrap());
    }

    #[test]
    fn rejects_changed_snapshot_content() {
        let original = sample_snapshot("snapshot-1", 10);
        let changed = sample_snapshot("snapshot-1", 20);

        let fingerprint = SnapshotFingerprint::calculate(&original).unwrap();

        assert!(!fingerprint.verify(&changed).unwrap());
    }

    #[test]
    fn rejects_different_snapshot_id() {
        let original = sample_snapshot("snapshot-1", 10);
        let other = sample_snapshot("snapshot-2", 10);

        let fingerprint = SnapshotFingerprint::calculate(&original).unwrap();

        assert!(!fingerprint.verify(&other).unwrap());
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let snapshot = sample_snapshot("snapshot-1", 10);
        let mut fingerprint =
            SnapshotFingerprint::calculate(&snapshot).unwrap();

        fingerprint.algorithm = "unknown-hash".to_owned();

        assert!(matches!(
            fingerprint.verify(&snapshot),
            Err(FingerprintError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn serializes_fingerprint_as_json() {
        let snapshot = sample_snapshot("snapshot-1", 10);
        let fingerprint = SnapshotFingerprint::calculate(&snapshot).unwrap();

        let json = serde_json::to_string(&fingerprint).unwrap();
        let decoded: SnapshotFingerprint =
            serde_json::from_str(&json).unwrap();

        assert_eq!(fingerprint, decoded);
    }
}
