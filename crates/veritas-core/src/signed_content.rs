use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

use crate::content_digest::{
    digest_canonical,
    ContentDigest,
    DigestError,
};
use crate::key_fingerprint::{
    fingerprint_public_key,
    KeyAlgorithm,
    KeyFingerprint,
};
use crate::public_key_validation::{
    validate_ed25519_public_key,
    PublicKeyValidationError,
};
use crate::signature_verification::{
    verify_ed25519_signature,
    SignatureVerificationError,
};

const SIGNED_CONTENT_VERSION: u32 = 1;
const SIGNATURE_DOMAIN: &[u8] = b"VERITAS-RS:SIGNED-CONTENT:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedContent {
    version: u32,
    digest: ContentDigest,
    algorithm: String,
    public_key: Vec<u8>,
    key_fingerprint: KeyFingerprint,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedContentError {
    Digest(String),
    InvalidPublicKey(String),
    Fingerprint(String),
    Signature(String),
    UnsupportedVersion(u32),
    InvalidAlgorithm,
}

impl fmt::Display for SignedContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Digest(message) => write!(f, "content digest error: {message}"),
            Self::InvalidPublicKey(message) => {
                write!(f, "public key validation error: {message}")
            }
            Self::Fingerprint(message) => {
                write!(f, "key fingerprint error: {message}")
            }
            Self::Signature(message) => {
                write!(f, "signature error: {message}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported signed-content version: {version}")
            }
            Self::InvalidAlgorithm => {
                write!(f, "unsupported signature algorithm")
            }
        }
    }
}

impl std::error::Error for SignedContentError {}

impl From<DigestError> for SignedContentError {
    fn from(value: DigestError) -> Self {
        Self::Digest(value.to_string())
    }
}

impl From<PublicKeyValidationError> for SignedContentError {
    fn from(value: PublicKeyValidationError) -> Self {
        Self::InvalidPublicKey(value.to_string())
    }
}

impl From<SignatureVerificationError> for SignedContentError {
    fn from(value: SignatureVerificationError) -> Self {
        Self::Signature(value.to_string())
    }
}

impl SignedContent {
    pub fn sign(
        content: &Value,
        signing_key: &SigningKey,
    ) -> Result<Self, SignedContentError> {
        let digest = digest_canonical(content)?;
        let public_key = signing_key.verifying_key().to_bytes();

        let validated_key = validate_ed25519_public_key(&public_key)?;
        let key_fingerprint = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            validated_key.as_bytes(),
        )
        .map_err(|error| SignedContentError::Fingerprint(error.to_string()))?;

        let signing_message = signature_message(&digest);
        let signature = signing_key.sign(&signing_message);

        Ok(Self {
            version: SIGNED_CONTENT_VERSION,
            digest,
            algorithm: "ed25519".to_owned(),
            public_key: public_key.to_vec(),
            key_fingerprint,
            signature: signature.to_bytes().to_vec(),
        })
    }

    pub fn verify(&self, content: &Value) -> Result<(), SignedContentError> {
        if self.version != SIGNED_CONTENT_VERSION {
            return Err(SignedContentError::UnsupportedVersion(self.version));
        }

        if self.algorithm != "ed25519" {
            return Err(SignedContentError::InvalidAlgorithm);
        }

        let validated_key = validate_ed25519_public_key(&self.public_key)?;

        let expected_fingerprint = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            validated_key.as_bytes(),
        )
        .map_err(|error| SignedContentError::Fingerprint(error.to_string()))?;

        if expected_fingerprint != self.key_fingerprint {
            return Err(SignedContentError::Fingerprint(
                "public key fingerprint does not match".to_owned(),
            ));
        }

        let actual_digest = digest_canonical(content)?;

        if actual_digest != self.digest {
            return Err(SignedContentError::Digest(
                "content digest does not match signed content".to_owned(),
            ));
        }

        let message = signature_message(&self.digest);

        verify_ed25519_signature(
            &self.public_key,
            &message,
            &self.signature,
        )?;

        Ok(())
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn digest(&self) -> &ContentDigest {
        &self.digest
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn key_fingerprint(&self) -> &KeyFingerprint {
        &self.key_fingerprint
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

fn signature_message(digest: &ContentDigest) -> Vec<u8> {
    let digest_bytes = digest.to_string();

    let mut message = Vec::with_capacity(
        SIGNATURE_DOMAIN.len() + digest_bytes.len() + 4,
    );

    message.extend_from_slice(SIGNATURE_DOMAIN);
    message.extend_from_slice(&SIGNED_CONTENT_VERSION.to_be_bytes());
    message.extend_from_slice(&(digest_bytes.len() as u32).to_be_bytes());
    message.extend_from_slice(digest_bytes.as_bytes());

    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signs_and_verifies_content() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let content = json!({
            "artifact": "research-result",
            "version": 1
        });

        let signed = SignedContent::sign(&content, &signing_key).unwrap();

        assert!(signed.verify(&content).is_ok());
    }

    #[test]
    fn rejects_modified_content() {
        let signing_key = SigningKey::from_bytes(&[43u8; 32]);
        let original = json!({"value": 100});
        let modified = json!({"value": 101});

        let signed = SignedContent::sign(&original, &signing_key).unwrap();

        assert!(matches!(
            signed.verify(&modified),
            Err(SignedContentError::Digest(_))
        ));
    }

    #[test]
    fn rejects_modified_signature() {
        let signing_key = SigningKey::from_bytes(&[44u8; 32]);
        let content = json!({"name": "VERITAS-RS"});

        let mut signed = SignedContent::sign(&content, &signing_key).unwrap();
        signed.signature[0] ^= 0x01;

        assert!(signed.verify(&content).is_err());
    }

    #[test]
    fn rejects_modified_public_key() {
        let signing_key = SigningKey::from_bytes(&[45u8; 32]);
        let content = json!({"dataset": "example"});

        let mut signed = SignedContent::sign(&content, &signing_key).unwrap();
        signed.public_key[0] ^= 0x01;

        assert!(signed.verify(&content).is_err());
    }

    #[test]
    fn preserves_signed_content_through_json_round_trip() {
        let signing_key = SigningKey::from_bytes(&[46u8; 32]);
        let content = json!({
            "experiment": "reproducibility",
            "seed": 42
        });

        let signed = SignedContent::sign(&content, &signing_key).unwrap();

        let encoded = serde_json::to_vec(&signed).unwrap();
        let decoded: SignedContent = serde_json::from_slice(&encoded).unwrap();

        assert_eq!(signed, decoded);
        assert!(decoded.verify(&content).is_ok());
    }

    #[test]
    fn rejects_unsupported_version() {
        let signing_key = SigningKey::from_bytes(&[47u8; 32]);
        let content = json!({"value": true});

        let mut signed = SignedContent::sign(&content, &signing_key).unwrap();
        signed.version = 99;

        assert_eq!(
            signed.verify(&content),
            Err(SignedContentError::UnsupportedVersion(99))
        );
    }
}
