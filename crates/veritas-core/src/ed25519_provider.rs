//! Ed25519 implementation for signed event checkpoints.

use std::collections::BTreeMap;

use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey,
};

use crate::{
    CheckpointSigner,
    CheckpointVerifier,
};

/// Ed25519 signing key used to authenticate checkpoints.
///
/// Keep the secret key private and never include it in experiment
/// manifests, logs, or serialized checkpoint documents.
pub struct Ed25519CheckpointSigner {
    signer_id: String,
    signing_key: SigningKey,
}

impl Ed25519CheckpointSigner {
    /// Creates a signer from a 32-byte secret key.
    ///
    /// The caller is responsible for securely generating and storing
    /// the secret key.
    pub fn from_secret_bytes(
        signer_id: impl Into<String>,
        secret: [u8; 32],
    ) -> Result<Self, String> {
        let signer_id = signer_id.into();

        if signer_id.trim().is_empty() {
            return Err("signer identifier cannot be empty".to_owned());
        }

        Ok(Self {
            signer_id,
            signing_key: SigningKey::from_bytes(&secret),
        })
    }

    /// Returns the corresponding 32-byte public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }
}

impl CheckpointSigner for Ed25519CheckpointSigner {
    fn signer_id(&self) -> &str {
        &self.signer_id
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let signature = self.signing_key.sign(payload);
        Ok(signature.to_bytes().to_vec())
    }
}

/// Verifier containing explicitly registered trusted public keys.
#[derive(Default)]
pub struct Ed25519CheckpointVerifier {
    trusted_keys: BTreeMap<String, VerifyingKey>,
}

impl Ed25519CheckpointVerifier {
    /// Creates an empty trusted-key registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted Ed25519 public key.
    ///
    /// Registration establishes trust only if the caller has
    /// independently authenticated the public key.
    pub fn register_key(
        &mut self,
        signer_id: impl Into<String>,
        public_key: [u8; 32],
    ) -> Result<(), String> {
        let signer_id = signer_id.into();

        if signer_id.trim().is_empty() {
            return Err("signer identifier cannot be empty".to_owned());
        }

        let key = VerifyingKey::from_bytes(&public_key)
            .map_err(|error| error.to_string())?;

        self.trusted_keys.insert(signer_id, key);
        Ok(())
    }

    /// Removes a registered public key.
    pub fn remove_key(&mut self, signer_id: &str) -> bool {
        self.trusted_keys.remove(signer_id).is_some()
    }

    /// Returns whether a signer identifier is registered.
    #[must_use]
    pub fn contains_key(&self, signer_id: &str) -> bool {
        self.trusted_keys.contains_key(signer_id)
    }
}

impl CheckpointVerifier for Ed25519CheckpointVerifier {
    fn verify(
        &self,
        signer_id: &str,
        payload: &[u8],
        signature: &[u8],
    ) -> Result<bool, String> {
        let key = self
            .trusted_keys
            .get(signer_id)
            .ok_or_else(|| format!("untrusted signer: {signer_id}"))?;

        let signature = Signature::from_slice(signature)
            .map_err(|error| error.to_string())?;

        Ok(key.verify_strict(payload, &signature).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CheckpointSigner,
        CheckpointVerifier,
    };

    #[test]
    fn signs_and_verifies_payload() {
        let secret = [7_u8; 32];

        let signer = Ed25519CheckpointSigner::from_secret_bytes(
            "research-key-01",
            secret,
        )
        .expect("create signer");

        let mut verifier = Ed25519CheckpointVerifier::new();

        verifier
            .register_key(signer.signer_id(), signer.public_key_bytes())
            .expect("register public key");

        let payload = b"VERITAS-RS checkpoint test";
        let signature = signer.sign(payload).expect("sign payload");

        assert!(
            verifier
                .verify(signer.signer_id(), payload, &signature)
                .expect("verify signature")
        );
    }

    #[test]
    fn rejects_modified_payload() {
        let signer = Ed25519CheckpointSigner::from_secret_bytes(
            "research-key-02",
            [9_u8; 32],
        )
        .expect("create signer");

        let mut verifier = Ed25519CheckpointVerifier::new();

        verifier
            .register_key(signer.signer_id(), signer.public_key_bytes())
            .expect("register public key");

        let signature = signer.sign(b"original payload")
            .expect("sign payload");

        assert!(
            !verifier
                .verify(
                    signer.signer_id(),
                    b"modified payload",
                    &signature,
                )
                .expect("verification operation")
        );
    }

    #[test]
    fn rejects_unknown_signer() {
        let verifier = Ed25519CheckpointVerifier::new();

        assert!(
            verifier
                .verify("unknown", b"payload", &[0_u8; 64])
                .is_err()
        );
    }
}
