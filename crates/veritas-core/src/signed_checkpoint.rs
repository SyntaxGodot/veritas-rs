//! Ed25519 signatures for event-chain checkpoints.

use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::EventCheckpoint;

/// Domain separator for signed checkpoint payloads.
const SIGNING_DOMAIN: &[u8] = b"VERITAS-RS:SIGNED-CHECKPOINT:v1\0";

/// Errors produced by checkpoint signing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedCheckpointError {
    /// The underlying checkpoint is invalid.
    InvalidCheckpoint,

    /// Checkpoint serialization failed.
    Serialization,

    /// The stored public key has an invalid length or encoding.
    InvalidPublicKey,

    /// The stored signature has an invalid length.
    InvalidSignature,

    /// The supplied trusted key does not match the embedded key.
    PublicKeyMismatch,

    /// The cryptographic signature is invalid.
    VerificationFailed,
}

/// An event checkpoint authenticated with an Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEventCheckpoint {
    /// The checkpoint being authenticated.
    pub checkpoint: EventCheckpoint,

    /// Ed25519 public key bytes (32 bytes).
    pub public_key: Vec<u8>,

    /// Ed25519 signature bytes (64 bytes).
    pub signature: Vec<u8>,
}

impl SignedEventCheckpoint {
    /// Signs a validated checkpoint using an Ed25519 private key.
    ///
    /// # Errors
    ///
    /// Returns an error if checkpoint validation or serialization fails.
    pub fn sign(
        checkpoint: EventCheckpoint,
        signing_key: &SigningKey,
    ) -> Result<Self, SignedCheckpointError> {
        checkpoint
            .validate()
            .map_err(|_| SignedCheckpointError::InvalidCheckpoint)?;

        let payload = signing_payload(&checkpoint)?;
        let signature = signing_key.sign(&payload);

        Ok(Self {
            checkpoint,
            public_key: signing_key.verifying_key().to_bytes().to_vec(),
            signature: signature.to_bytes().to_vec(),
        })
    }

    /// Verifies the signature against an explicitly trusted public key.
    ///
    /// The caller is responsible for obtaining this key through a trusted
    /// channel, such as a verified key registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the checkpoint, key, or signature is invalid.
    pub fn verify_with_trusted_key(
        &self,
        trusted_key: &VerifyingKey,
    ) -> Result<(), SignedCheckpointError> {
        self.checkpoint
            .validate()
            .map_err(|_| SignedCheckpointError::InvalidCheckpoint)?;

        if self.public_key.as_slice() != trusted_key.to_bytes().as_slice() {
            return Err(SignedCheckpointError::PublicKeyMismatch);
        }

        let signature_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SignedCheckpointError::InvalidSignature)?;

        let signature = Signature::from_bytes(&signature_bytes);
        let payload = signing_payload(&self.checkpoint)?;

        trusted_key
            .verify(&payload, &signature)
            .map_err(|_| SignedCheckpointError::VerificationFailed)
    }

    /// Reconstructs the embedded public key and verifies the signature.
    ///
    /// This checks cryptographic consistency, but does not establish
    /// the identity or trustworthiness of the key owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the embedded key or signature is invalid.
    pub fn verify_embedded_key(
        &self,
    ) -> Result<(), SignedCheckpointError> {
        let key_bytes: [u8; 32] = self
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| SignedCheckpointError::InvalidPublicKey)?;

        let key = VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| SignedCheckpointError::InvalidPublicKey)?;

        self.verify_with_trusted_key(&key)
    }
}

/// Builds the domain-separated bytes covered by the signature.
fn signing_payload(
    checkpoint: &EventCheckpoint,
) -> Result<Vec<u8>, SignedCheckpointError> {
    let serialized = serde_json::to_vec(checkpoint)
        .map_err(|_| SignedCheckpointError::Serialization)?;

    let mut payload = Vec::with_capacity(
        SIGNING_DOMAIN.len() + serialized.len()
    );

    payload.extend_from_slice(SIGNING_DOMAIN);
    payload.extend_from_slice(&serialized);

    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EventChain, EventCheckpoint, PipelineEvent, PipelineEventKind,
        VerificationStatus,
    };

    fn checkpoint() -> EventCheckpoint {
        let mut chain = EventChain::new();

        let event = PipelineEvent::new(
            "signed-checkpoint-test",
            0,
            1_000,
            PipelineEventKind::PipelineCompleted {
                status: VerificationStatus::Passed,
            },
        );

        chain.append(event).expect("append event");

        EventCheckpoint::from_chain(&chain)
            .expect("create checkpoint")
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn signs_and_verifies_checkpoint() {
        let key = signing_key();
        let signed = SignedEventCheckpoint::sign(
            checkpoint(),
            &key,
        ).expect("sign checkpoint");

        assert!(signed.verify_with_trusted_key(
            &key.verifying_key()
        ).is_ok());
    }

    #[test]
    fn rejects_wrong_trusted_key() {
        let key = signing_key();
        let wrong_key = SigningKey::from_bytes(&[9_u8; 32]);

        let signed = SignedEventCheckpoint::sign(
            checkpoint(),
            &key,
        ).expect("sign checkpoint");

        assert_eq!(
            signed.verify_with_trusted_key(&wrong_key.verifying_key()),
            Err(SignedCheckpointError::PublicKeyMismatch)
        );
    }

    #[test]
    fn rejects_modified_checkpoint() {
        let key = signing_key();
        let mut signed = SignedEventCheckpoint::sign(
            checkpoint(),
            &key,
        ).expect("sign checkpoint");

        signed.checkpoint.experiment_id = "tampered".to_owned();

        assert_eq!(
            signed.verify_with_trusted_key(&key.verifying_key()),
            Err(SignedCheckpointError::VerificationFailed)
        );
    }

    #[test]
    fn verifies_embedded_key_signature() {
        let key = signing_key();
        let signed = SignedEventCheckpoint::sign(
            checkpoint(),
            &key,
        ).expect("sign checkpoint");

        assert!(signed.verify_embedded_key().is_ok());
    }
}
