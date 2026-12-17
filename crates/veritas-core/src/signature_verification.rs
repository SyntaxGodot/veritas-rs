use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::fmt;

use crate::public_key_validation::{
    validate_ed25519_public_key,
    PublicKeyValidationError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureVerificationError {
    InvalidPublicKey(PublicKeyValidationError),
    InvalidSignatureLength {
        expected: usize,
        actual: usize,
    },
    InvalidSignatureEncoding,
    VerificationFailed,
}

impl fmt::Display for SignatureVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey(error) => {
                write!(f, "invalid public key: {error}")
            }
            Self::InvalidSignatureLength { expected, actual } => {
                write!(
                    f,
                    "invalid signature length: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidSignatureEncoding => {
                write!(f, "invalid Ed25519 signature encoding")
            }
            Self::VerificationFailed => {
                write!(f, "Ed25519 signature verification failed")
            }
        }
    }
}

impl std::error::Error for SignatureVerificationError {}

impl From<PublicKeyValidationError> for SignatureVerificationError {
    fn from(value: PublicKeyValidationError) -> Self {
        Self::InvalidPublicKey(value)
    }
}

pub const ED25519_SIGNATURE_LENGTH: usize = 64;

pub fn verify_ed25519_signature(
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), SignatureVerificationError> {
    let validated_key = validate_ed25519_public_key(public_key_bytes)?;

    if signature_bytes.len() != ED25519_SIGNATURE_LENGTH {
        return Err(SignatureVerificationError::InvalidSignatureLength {
            expected: ED25519_SIGNATURE_LENGTH,
            actual: signature_bytes.len(),
        });
    }

    let signature = Signature::from_slice(signature_bytes)
        .map_err(|_| SignatureVerificationError::InvalidSignatureEncoding)?;

    let key = VerifyingKey::from_bytes(validated_key.as_bytes())
        .map_err(|_| SignatureVerificationError::VerificationFailed)?;

    key.verify_strict(message, &signature)
        .map_err(|_| SignatureVerificationError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verifies_valid_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let message = b"VERITAS-RS integrity test";
        let signature = signing_key.sign(message);

        let result = verify_ed25519_signature(
            signing_key.verifying_key().as_bytes(),
            message,
            &signature.to_bytes(),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn rejects_modified_message() {
        let signing_key = SigningKey::from_bytes(&[8u8; 32]);
        let signature = signing_key.sign(b"original message");

        let result = verify_ed25519_signature(
            signing_key.verifying_key().as_bytes(),
            b"modified message",
            &signature.to_bytes(),
        );

        assert_eq!(
            result,
            Err(SignatureVerificationError::VerificationFailed)
        );
    }

    #[test]
    fn rejects_signature_with_wrong_length() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let result = verify_ed25519_signature(
            signing_key.verifying_key().as_bytes(),
            b"message",
            &[0u8; 63],
        );

        assert!(matches!(
            result,
            Err(SignatureVerificationError::InvalidSignatureLength {
                expected: 64,
                actual: 63
            })
        ));
    }

    #[test]
    fn rejects_invalid_public_key() {
        let result = verify_ed25519_signature(
            &[0u8; 31],
            b"message",
            &[0u8; 64],
        );

        assert!(matches!(
            result,
            Err(SignatureVerificationError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn rejects_signature_from_another_key() {
        let first = SigningKey::from_bytes(&[10u8; 32]);
        let second = SigningKey::from_bytes(&[11u8; 32]);

        let message = b"authenticated content";
        let signature = first.sign(message);

        let result = verify_ed25519_signature(
            second.verifying_key().as_bytes(),
            message,
            &signature.to_bytes(),
        );

        assert_eq!(
            result,
            Err(SignatureVerificationError::VerificationFailed)
        );
    }
}
