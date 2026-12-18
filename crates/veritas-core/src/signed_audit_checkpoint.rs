use ed25519_dalek::{
    Signature,
    Signer,
    SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::audit_checkpoint::{
    AuditCheckpoint,
    AuditCheckpointError,
};
use crate::key_fingerprint::{
    fingerprint_public_key,
    KeyAlgorithm,
    KeyFingerprint,
};

pub const SIGNED_CHECKPOINT_VERSION: u32 = 1;
const SIGNED_CHECKPOINT_DOMAIN: &[u8] =
    b"VERITAS-RS:SIGNED-AUDIT-CHECKPOINT:V1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditCheckpoint {
    version: u32,
    checkpoint: AuditCheckpoint,
    signer_public_key: Vec<u8>,
    signer_fingerprint: KeyFingerprint,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedCheckpointError {
    UnsupportedVersion(u32),
    InvalidPublicKeyLength,
    InvalidPublicKey(String),
    InvalidSignatureLength,
    InvalidSignature,
    InvalidFingerprint,
    Checkpoint(AuditCheckpointError),
    Serialization(String),
}

impl std::fmt::Display for SignedCheckpointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported signed checkpoint version: {version}")
            }
            Self::InvalidPublicKeyLength => {
                write!(formatter, "invalid Ed25519 public key length")
            }
            Self::InvalidPublicKey(message) => {
                write!(formatter, "invalid Ed25519 public key: {message}")
            }
            Self::InvalidSignatureLength => {
                write!(formatter, "invalid Ed25519 signature length")
            }
            Self::InvalidSignature => {
                write!(formatter, "checkpoint signature verification failed")
            }
            Self::InvalidFingerprint => {
                write!(formatter, "signer fingerprint does not match public key")
            }
            Self::Checkpoint(error) => {
                write!(formatter, "checkpoint validation failed: {error}")
            }
            Self::Serialization(message) => {
                write!(formatter, "serialization failed: {message}")
            }
        }
    }
}

impl std::error::Error for SignedCheckpointError {}

impl From<AuditCheckpointError> for SignedCheckpointError {
    fn from(error: AuditCheckpointError) -> Self {
        Self::Checkpoint(error)
    }
}

impl SignedAuditCheckpoint {
    pub fn sign(
        checkpoint: AuditCheckpoint,
        signing_key: &SigningKey,
    ) -> Result<Self, SignedCheckpointError> {
        checkpoint.validate()?;

        let public_key = signing_key.verifying_key().to_bytes();

        let fingerprint = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            &public_key,
        )
        .map_err(|_| SignedCheckpointError::InvalidFingerprint)?;

        let message = Self::signature_message(
            SIGNED_CHECKPOINT_VERSION,
            &checkpoint,
            &fingerprint,
        )?;

        let signature = signing_key.sign(&message);

        Ok(Self {
            version: SIGNED_CHECKPOINT_VERSION,
            checkpoint,
            signer_public_key: public_key.to_vec(),
            signer_fingerprint: fingerprint,
            signature: signature.to_bytes().to_vec(),
        })
    }

    pub fn verify(&self) -> Result<(), SignedCheckpointError> {
        if self.version != SIGNED_CHECKPOINT_VERSION {
            return Err(SignedCheckpointError::UnsupportedVersion(self.version));
        }

        self.checkpoint.validate()?;

        let public_key_bytes: [u8; 32] = self
            .signer_public_key
            .as_slice()
            .try_into()
            .map_err(|_| SignedCheckpointError::InvalidPublicKeyLength)?;

        let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
            .map_err(|error| {
                SignedCheckpointError::InvalidPublicKey(error.to_string())
            })?;

        let expected_fingerprint = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            &public_key_bytes,
        )
        .map_err(|_| SignedCheckpointError::InvalidFingerprint)?;

        if expected_fingerprint != self.signer_fingerprint {
            return Err(SignedCheckpointError::InvalidFingerprint);
        }

        let signature_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SignedCheckpointError::InvalidSignatureLength)?;

        let signature = Signature::from_bytes(&signature_bytes);

        let message = Self::signature_message(
            self.version,
            &self.checkpoint,
            &self.signer_fingerprint,
        )?;

        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| SignedCheckpointError::InvalidSignature)
    }

    pub fn verify_expected_signer(
        &self,
        expected_fingerprint: &KeyFingerprint,
    ) -> Result<(), SignedCheckpointError> {
        self.verify()?;

        if &self.signer_fingerprint != expected_fingerprint {
            return Err(SignedCheckpointError::InvalidFingerprint);
        }

        Ok(())
    }

    fn signature_message(
        version: u32,
        checkpoint: &AuditCheckpoint,
        fingerprint: &KeyFingerprint,
    ) -> Result<Vec<u8>, SignedCheckpointError> {
        let checkpoint_bytes = serde_json::to_vec(checkpoint)
            .map_err(|error| {
                SignedCheckpointError::Serialization(error.to_string())
            })?;

        let fingerprint_bytes = fingerprint.to_string();

        let mut message = Vec::with_capacity(
            SIGNED_CHECKPOINT_DOMAIN.len()
                + 4
                + 8
                + checkpoint_bytes.len()
                + fingerprint_bytes.len(),
        );

        message.extend_from_slice(SIGNED_CHECKPOINT_DOMAIN);
        message.extend_from_slice(&version.to_be_bytes());

        message.extend_from_slice(
            &(checkpoint_bytes.len() as u64).to_be_bytes(),
        );
        message.extend_from_slice(&checkpoint_bytes);

        message.extend_from_slice(
            &(fingerprint_bytes.len() as u64).to_be_bytes(),
        );
        message.extend_from_slice(fingerprint_bytes.as_bytes());

        Ok(message)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn checkpoint(&self) -> &AuditCheckpoint {
        &self.checkpoint
    }

    pub fn signer_public_key(&self) -> &[u8] {
        &self.signer_public_key
    }

    pub fn signer_fingerprint(&self) -> &KeyFingerprint {
        &self.signer_fingerprint
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::AuditChain;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn signs_and_verifies_checkpoint() {
        let chain = AuditChain::new();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();

        let signed =
            SignedAuditCheckpoint::sign(checkpoint, &signing_key(11)).unwrap();

        assert!(signed.verify().is_ok());
    }

    #[test]
    fn rejects_wrong_expected_signer() {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let signed =
            SignedAuditCheckpoint::sign(checkpoint, &signing_key(12)).unwrap();

        let other_fingerprint = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            &signing_key(13).verifying_key().to_bytes(),
        )
        .unwrap();

        assert_eq!(
            signed.verify_expected_signer(&other_fingerprint),
            Err(SignedCheckpointError::InvalidFingerprint)
        );
    }

    #[test]
    fn rejects_tampered_signature() {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let signed =
            SignedAuditCheckpoint::sign(checkpoint, &signing_key(14)).unwrap();

        let mut value = serde_json::to_value(&signed).unwrap();
        value["signature"] = serde_json::json!(vec![0_u8; 64]);

        let altered: SignedAuditCheckpoint =
            serde_json::from_value(value).unwrap();

        assert_eq!(
            altered.verify(),
            Err(SignedCheckpointError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_tampered_public_key() {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let signed =
            SignedAuditCheckpoint::sign(checkpoint, &signing_key(15)).unwrap();

        let mut value = serde_json::to_value(&signed).unwrap();
        value["signer_public_key"] = serde_json::json!(vec![16_u8; 32]);

        let altered: SignedAuditCheckpoint =
            serde_json::from_value(value).unwrap();

        assert!(altered.verify().is_err());
    }

    #[test]
    fn serialization_round_trip_preserves_signature() {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let signed =
            SignedAuditCheckpoint::sign(checkpoint, &signing_key(17)).unwrap();

        let bytes = serde_json::to_vec(&signed).unwrap();

        let restored: SignedAuditCheckpoint =
            serde_json::from_slice(&bytes).unwrap();

        assert_eq!(restored, signed);
        assert!(restored.verify().is_ok());
    }
}
