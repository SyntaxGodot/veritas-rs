//! Monotonic snapshot generations and replay protection.

use ed25519_dalek::{
    Signature,
    Signer,
    SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::KeyManagementSnapshot;

const GENERATION_DOMAIN: &[u8] =
    b"VERITAS-RS:SNAPSHOT-GENERATION:v1\0";

/// Current generation record schema version.
pub const SNAPSHOT_GENERATION_VERSION: u32 = 1;

/// A signed snapshot generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotGeneration {
    /// Generation schema version.
    pub schema_version: u32,

    /// Stable identity of the snapshot stream.
    pub stream_id: String,

    /// Monotonically increasing generation number.
    pub generation: u64,

    /// Signing-key identifier.
    pub signer_id: String,

    /// Embedded key-management snapshot.
    pub snapshot: KeyManagementSnapshot,

    /// Ed25519 signature.
    pub signature: Vec<u8>,
}

/// Errors from generation and replay validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotGenerationError {
    /// Unsupported generation schema.
    UnsupportedVersion(u32),

    /// Required identifier is empty.
    InvalidIdentifier,

    /// Generation zero is not accepted.
    InvalidGeneration,

    /// Snapshot validation failed.
    InvalidSnapshot,

    /// Signature serialization failed.
    Serialization(String),

    /// Public key is invalid.
    InvalidPublicKey,

    /// Signature length is invalid.
    InvalidSignatureLength,

    /// Signature verification failed.
    InvalidSignature,

    /// The generation is not newer than trusted state.
    ReplayDetected {
        /// Last accepted generation.
        last_accepted: u64,
        /// Incoming generation.
        received: u64,
    },

    /// The snapshot stream differs from trusted state.
    StreamMismatch,
}

/// Trusted replay-protection state.
///
/// This state must be stored separately from the snapshot being verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationState {
    /// Snapshot stream identity.
    pub stream_id: String,

    /// Last accepted generation.
    pub last_accepted_generation: u64,
}

impl GenerationState {
    /// Creates replay-protection state for a new stream.
    pub fn new(
        stream_id: impl Into<String>,
    ) -> Result<Self, SnapshotGenerationError> {
        let stream_id = stream_id.into();

        if stream_id.trim().is_empty() {
            return Err(SnapshotGenerationError::InvalidIdentifier);
        }

        Ok(Self {
            stream_id,
            last_accepted_generation: 0,
        })
    }

    /// Validates a signed snapshot and advances the accepted generation.
    ///
    /// Call this only after verifying the snapshot signature. Persist the
    /// updated state atomically before accepting the new snapshot.
    pub fn accept(
        &mut self,
        candidate: &SnapshotGeneration,
        trusted_public_key: &[u8; 32],
        expected_signer_id: &str,
    ) -> Result<(), SnapshotGenerationError> {
        candidate.verify(trusted_public_key, expected_signer_id)?;

        if candidate.stream_id != self.stream_id {
            return Err(SnapshotGenerationError::StreamMismatch);
        }

        if candidate.generation <= self.last_accepted_generation {
            return Err(SnapshotGenerationError::ReplayDetected {
                last_accepted: self.last_accepted_generation,
                received: candidate.generation,
            });
        }

        self.last_accepted_generation = candidate.generation;
        Ok(())
    }
}

impl SnapshotGeneration {
    /// Creates a signed snapshot generation.
    pub fn sign(
        snapshot: KeyManagementSnapshot,
        stream_id: impl Into<String>,
        generation: u64,
        signer_id: impl Into<String>,
        secret_key: &[u8; 32],
    ) -> Result<Self, SnapshotGenerationError> {
        let stream_id = stream_id.into();
        let signer_id = signer_id.into();

        if stream_id.trim().is_empty() || signer_id.trim().is_empty() {
            return Err(SnapshotGenerationError::InvalidIdentifier);
        }

        if generation == 0 {
            return Err(SnapshotGenerationError::InvalidGeneration);
        }

        snapshot
            .validate()
            .map_err(|_| SnapshotGenerationError::InvalidSnapshot)?;

        let payload = generation_payload(
            SNAPSHOT_GENERATION_VERSION,
            &stream_id,
            generation,
            &signer_id,
            &snapshot,
        )?;

        let signing_key = SigningKey::from_bytes(secret_key);
        let signature = signing_key.sign(&payload);

        Ok(Self {
            schema_version: SNAPSHOT_GENERATION_VERSION,
            stream_id,
            generation,
            signer_id,
            snapshot,
            signature: signature.to_bytes().to_vec(),
        })
    }

    /// Verifies the signed generation.
    pub fn verify(
        &self,
        trusted_public_key: &[u8; 32],
        expected_signer_id: &str,
    ) -> Result<(), SnapshotGenerationError> {
        if self.schema_version != SNAPSHOT_GENERATION_VERSION {
            return Err(
                SnapshotGenerationError::UnsupportedVersion(
                    self.schema_version,
                ),
            );
        }

        if self.stream_id.trim().is_empty()
            || self.signer_id.trim().is_empty()
            || self.signer_id != expected_signer_id
        {
            return Err(SnapshotGenerationError::InvalidIdentifier);
        }

        if self.generation == 0 {
            return Err(SnapshotGenerationError::InvalidGeneration);
        }

        self.snapshot
            .validate()
            .map_err(|_| SnapshotGenerationError::InvalidSnapshot)?;

        if self.signature.len() != 64 {
            return Err(
                SnapshotGenerationError::InvalidSignatureLength,
            );
        }

        let verifying_key = VerifyingKey::from_bytes(trusted_public_key)
            .map_err(|_| SnapshotGenerationError::InvalidPublicKey)?;

        let signature_bytes: [u8; 64] = self.signature
            .as_slice()
            .try_into()
            .map_err(|_| {
                SnapshotGenerationError::InvalidSignatureLength
            })?;

        let signature = Signature::from_bytes(&signature_bytes);

        let payload = generation_payload(
            self.schema_version,
            &self.stream_id,
            self.generation,
            &self.signer_id,
            &self.snapshot,
        )?;

        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| SnapshotGenerationError::InvalidSignature)
    }
}

fn generation_payload(
    version: u32,
    stream_id: &str,
    generation: u64,
    signer_id: &str,
    snapshot: &KeyManagementSnapshot,
) -> Result<Vec<u8>, SnapshotGenerationError> {
    let snapshot_bytes = serde_json::to_vec(snapshot)
        .map_err(|error| {
            SnapshotGenerationError::Serialization(error.to_string())
        })?;

    let stream_bytes = stream_id.as_bytes();
    let signer_bytes = signer_id.as_bytes();

    let stream_length = u64::try_from(stream_bytes.len())
        .map_err(|error| {
            SnapshotGenerationError::Serialization(error.to_string())
        })?;

    let signer_length = u64::try_from(signer_bytes.len())
        .map_err(|error| {
            SnapshotGenerationError::Serialization(error.to_string())
        })?;

    let snapshot_length = u64::try_from(snapshot_bytes.len())
        .map_err(|error| {
            SnapshotGenerationError::Serialization(error.to_string())
        })?;

    let mut payload = Vec::new();

    payload.extend_from_slice(GENERATION_DOMAIN);
    payload.extend_from_slice(&version.to_le_bytes());
    payload.extend_from_slice(&stream_length.to_le_bytes());
    payload.extend_from_slice(stream_bytes);
    payload.extend_from_slice(&generation.to_le_bytes());
    payload.extend_from_slice(&signer_length.to_le_bytes());
    payload.extend_from_slice(signer_bytes);
    payload.extend_from_slice(&snapshot_length.to_le_bytes());
    payload.extend_from_slice(&snapshot_bytes);

    Ok(payload)
}
