//! Signature verification backed by the trusted-key registry.

use crate::{
    CheckpointVerifier,
    Ed25519CheckpointVerifier,
    TrustedKeyError,
    TrustedKeyRegistry,
};

/// Errors produced by registry-backed verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryVerificationError {
    /// The signer is unknown or revoked.
    UntrustedKey(TrustedKeyError),

    /// Cryptographic verification failed.
    CryptographicFailure(String),

    /// Signature did not match the supplied payload.
    InvalidSignature,
}

/// Verifies signatures using only active keys from a trusted registry.
pub struct RegistryCheckpointVerifier<'a> {
    registry: &'a TrustedKeyRegistry,
}

impl<'a> RegistryCheckpointVerifier<'a> {
    /// Creates a verifier backed by the supplied registry.
    #[must_use]
    pub fn new(registry: &'a TrustedKeyRegistry) -> Self {
        Self { registry }
    }

    /// Verifies a signature using the active public key for a signer.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown or revoked keys, malformed
    /// signatures, or invalid signatures.
    pub fn verify_signature(
        &self,
        signer_id: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), RegistryVerificationError> {
        let public_key = self.registry
            .get_active_key(signer_id)
            .map_err(RegistryVerificationError::UntrustedKey)?;

        let mut verifier = Ed25519CheckpointVerifier::new();

        verifier
            .register_key(signer_id, *public_key)
            .map_err(RegistryVerificationError::CryptographicFailure)?;

        let valid = verifier
            .verify(signer_id, payload, signature)
            .map_err(RegistryVerificationError::CryptographicFailure)?;

        if !valid {
            return Err(RegistryVerificationError::InvalidSignature);
        }

        Ok(())
    }
}
