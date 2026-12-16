use ed25519_dalek::VerifyingKey;
use std::fmt;

use crate::key_fingerprint::{
    fingerprint_public_key,
    FingerprintError,
    KeyAlgorithm,
    KeyFingerprint,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyValidationError {
    InvalidLength {
        expected: usize,
        actual: usize,
    },
    InvalidEncoding,
    FingerprintFailure(String),
}

impl fmt::Display for PublicKeyValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid public key length: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidEncoding => {
                write!(f, "invalid Ed25519 public key encoding")
            }
            Self::FingerprintFailure(message) => {
                write!(f, "public key fingerprint failure: {message}")
            }
        }
    }
}

impl std::error::Error for PublicKeyValidationError {}

impl From<FingerprintError> for PublicKeyValidationError {
    fn from(value: FingerprintError) -> Self {
        Self::FingerprintFailure(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPublicKey {
    algorithm: KeyAlgorithm,
    encoded: [u8; 32],
    fingerprint: KeyFingerprint,
}

impl ValidatedPublicKey {
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.encoded
    }

    pub fn fingerprint(&self) -> &KeyFingerprint {
        &self.fingerprint
    }
}

pub fn validate_ed25519_public_key(
    bytes: &[u8],
) -> Result<ValidatedPublicKey, PublicKeyValidationError> {
    if bytes.len() != 32 {
        return Err(PublicKeyValidationError::InvalidLength {
            expected: 32,
            actual: bytes.len(),
        });
    }

    let mut encoded = [0u8; 32];
    encoded.copy_from_slice(bytes);

    VerifyingKey::from_bytes(&encoded)
        .map_err(|_| PublicKeyValidationError::InvalidEncoding)?;

    let fingerprint = fingerprint_public_key(
        KeyAlgorithm::Ed25519,
        &encoded,
    )?;

    Ok(ValidatedPublicKey {
        algorithm: KeyAlgorithm::Ed25519,
        encoded,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_key() {
        let result = validate_ed25519_public_key(&[]);
        assert!(matches!(
            result,
            Err(PublicKeyValidationError::InvalidLength {
                expected: 32,
                actual: 0
            })
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        let bytes = [7u8; 31];
        let result = validate_ed25519_public_key(&bytes);

        assert!(matches!(
            result,
            Err(PublicKeyValidationError::InvalidLength {
                expected: 32,
                actual: 31
            })
        ));
    }

    #[test]
    fn rejects_invalid_point_encoding() {
        let bytes = [0xffu8; 32];
        let result = validate_ed25519_public_key(&bytes);

        assert!(result.is_err());
    }

    #[test]
    fn accepts_a_valid_ed25519_public_key() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let validated =
            validate_ed25519_public_key(verifying_key.as_bytes()).unwrap();

        assert_eq!(validated.algorithm(), KeyAlgorithm::Ed25519);
        assert_eq!(validated.as_bytes(), verifying_key.as_bytes());
    }

    #[test]
    fn produces_a_stable_fingerprint() {
        use ed25519_dalek::SigningKey;

        let signing_key = SigningKey::from_bytes(&[19u8; 32]);
        let public_key = signing_key.verifying_key();

        let first =
            validate_ed25519_public_key(public_key.as_bytes()).unwrap();
        let second =
            validate_ed25519_public_key(public_key.as_bytes()).unwrap();

        assert_eq!(first.fingerprint(), second.fingerprint());
    }
}
