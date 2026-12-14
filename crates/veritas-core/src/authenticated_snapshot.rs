//! Ed25519-authenticated key-management snapshots.

use ed25519_dalek::{
    Signature,
    Signer,
    SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::KeyManagementSnapshot;

/// Domain separator for authenticated snapshot signatures.
const SIGNATURE_DOMAIN: &[u8] =
    b"VERITAS-RS:AUTHENTICATED-SNAPSHOT:v1\0";

/// Current authenticated snapshot envelope version.
pub const AUTHENTICATED_SNAPSHOT_VERSION: u32 = 1;

/// A snapshot accompanied by its Ed25519 authentication metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedSnapshot {
    /// Envelope schema version.
    pub schema_version: u32,

    /// Identifier of the signing key.
    pub signer_id: String,

    /// Key-management snapshot.
    pub snapshot: KeyManagementSnapshot,

    /// Ed25519 signature bytes.
    pub signature: Vec<u8>,
}

/// Errors produced by authenticated snapshot operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatedSnapshotError {
    /// The envelope version is unsupported.
    UnsupportedVersion(u32),

    /// The signer identifier is empty or invalid.
    InvalidSignerId,

    /// The embedded snapshot is invalid.
    InvalidSnapshot,

    /// Payload serialization failed.
    Serialization(String),

    /// The supplied public key is invalid.
    InvalidPublicKey,

    /// The signature has an invalid length.
    InvalidSignatureLength,

    /// Signature verification failed.
    SignatureVerificationFailed,
}

impl AuthenticatedSnapshot {
    /// Signs a snapshot using a 32-byte Ed25519 secret key.
    pub fn sign(
        snapshot: KeyManagementSnapshot,
        signer_id: impl Into<String>,
        secret_key: &[u8; 32],
    ) -> Result<Self, AuthenticatedSnapshotError> {
        snapshot
            .validate()
            .map_err(|_| AuthenticatedSnapshotError::InvalidSnapshot)?;

        let signer_id = signer_id.into();

        if signer_id.trim().is_empty() {
            return Err(AuthenticatedSnapshotError::InvalidSignerId);
        }

        let signing_key = SigningKey::from_bytes(secret_key);

        let payload = signature_payload(
            AUTHENTICATED_SNAPSHOT_VERSION,
            &signer_id,
            &snapshot,
        )?;

        let signature = signing_key.sign(&payload);

        Ok(Self {
            schema_version: AUTHENTICATED_SNAPSHOT_VERSION,
            signer_id,
            snapshot,
            signature: signature.to_bytes().to_vec(),
        })
    }

    /// Verifies the signature against an independently trusted public key.
    pub fn verify(
        &self,
        trusted_public_key: &[u8; 32],
        expected_signer_id: &str,
    ) -> Result<(), AuthenticatedSnapshotError> {
        if self.schema_version != AUTHENTICATED_SNAPSHOT_VERSION {
            return Err(
                AuthenticatedSnapshotError::UnsupportedVersion(
                    self.schema_version,
                ),
            );
        }

        if self.signer_id.trim().is_empty()
            || self.signer_id != expected_signer_id
        {
            return Err(AuthenticatedSnapshotError::InvalidSignerId);
        }

        self.snapshot
            .validate()
            .map_err(|_| AuthenticatedSnapshotError::InvalidSnapshot)?;

        if self.signature.len() != 64 {
            return Err(
                AuthenticatedSnapshotError::InvalidSignatureLength,
            );
        }

        let verifying_key = VerifyingKey::from_bytes(trusted_public_key)
            .map_err(|_| AuthenticatedSnapshotError::InvalidPublicKey)?;

        let signature_bytes: [u8; 64] = self.signature
            .as_slice()
            .try_into()
            .map_err(|_| {
                AuthenticatedSnapshotError::InvalidSignatureLength
            })?;

        let signature = Signature::from_bytes(&signature_bytes);

        let payload = signature_payload(
            self.schema_version,
            &self.signer_id,
            &self.snapshot,
        )?;

        verifying_key
            .verify_strict(&payload, &signature)
            .map_err(|_| {
                AuthenticatedSnapshotError::SignatureVerificationFailed
            })
    }
}

fn signature_payload(
    schema_version: u32,
    signer_id: &str,
    snapshot: &KeyManagementSnapshot,
) -> Result<Vec<u8>, AuthenticatedSnapshotError> {
    let snapshot_bytes = serde_json::to_vec(snapshot)
        .map_err(|error| {
            AuthenticatedSnapshotError::Serialization(
                error.to_string(),
            )
        })?;

    let signer_bytes = signer_id.as_bytes();

    let signer_length = u64::try_from(signer_bytes.len())
        .map_err(|error| {
            AuthenticatedSnapshotError::Serialization(
                error.to_string(),
            )
        })?;

    let snapshot_length = u64::try_from(snapshot_bytes.len())
        .map_err(|error| {
            AuthenticatedSnapshotError::Serialization(
                error.to_string(),
            )
        })?;

    let mut payload = Vec::with_capacity(
        SIGNATURE_DOMAIN.len()
            + 4
            + 8
            + signer_bytes.len()
            + 8
            + snapshot_bytes.len(),
    );

    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(&schema_version.to_le_bytes());
    payload.extend_from_slice(&signer_length.to_le_bytes());
    payload.extend_from_slice(signer_bytes);
    payload.extend_from_slice(&snapshot_length.to_le_bytes());
    payload.extend_from_slice(&snapshot_bytes);

    Ok(payload)
}
