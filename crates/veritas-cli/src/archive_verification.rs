//! Ed25519 verification for signed VERITAS archive digests.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::fmt;

use crate::archive_digest::ArchiveDigest;
use crate::archive_signature::{
    ArchiveSignature,
    SignatureAlgorithm,
};
use crate::archive_signing::signing_message;

/// Result of verifying an archive signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveVerificationResult {
    pub valid: bool,
    pub key_id: String,
    pub algorithm: String,
    pub message: String,
}

/// Verifies an archive signature using a trusted Ed25519 public key.
pub fn verify_archive_signature(
    digest: &ArchiveDigest,
    signature_record: &ArchiveSignature,
    verifying_key: &VerifyingKey,
) -> Result<ArchiveVerificationResult, ArchiveVerificationError> {
    signature_record
        .validate()
        .map_err(|error| ArchiveVerificationError::InvalidRecord(error.to_string()))?;

    if signature_record.algorithm != SignatureAlgorithm::Ed25519 {
        return Err(ArchiveVerificationError::UnsupportedSignatureAlgorithm);
    }

    if signature_record.digest_algorithm != digest.algorithm.as_str() {
        return Err(ArchiveVerificationError::DigestAlgorithmMismatch);
    }

    if signature_record.digest_hex != digest.digest_hex {
        return Err(ArchiveVerificationError::DigestMismatch);
    }

    let signature_bytes = decode_hex(&signature_record.signature_hex)?;

    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| ArchiveVerificationError::InvalidSignatureEncoding)?;

    verifying_key
        .verify(&signing_message(digest), &signature)
        .map_err(|_| ArchiveVerificationError::CryptographicVerificationFailed)?;

    Ok(ArchiveVerificationResult {
        valid: true,
        key_id: signature_record.key_id.clone(),
        algorithm: signature_record.algorithm.as_str().to_string(),
        message: "Archive signature verified successfully".to_string(),
    })
}

fn decode_hex(value: &str) -> Result<Vec<u8>, ArchiveVerificationError> {
    if value.len() % 2 != 0 {
        return Err(ArchiveVerificationError::InvalidSignatureEncoding);
    }

    let mut output = Vec::with_capacity(value.len() / 2);

    for pair in value.as_bytes().chunks_exact(2) {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        output.push((high << 4) | low);
    }

    Ok(output)
}

fn hex_value(value: u8) -> Result<u8, ArchiveVerificationError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(ArchiveVerificationError::InvalidSignatureEncoding),
    }
}

/// Errors returned by archive signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveVerificationError {
    InvalidRecord(String),
    UnsupportedSignatureAlgorithm,
    DigestAlgorithmMismatch,
    DigestMismatch,
    InvalidSignatureEncoding,
    CryptographicVerificationFailed,
}

impl fmt::Display for ArchiveVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRecord(message) => {
                write!(formatter, "invalid signature record: {message}")
            }
            Self::UnsupportedSignatureAlgorithm => {
                formatter.write_str("unsupported signature algorithm")
            }
            Self::DigestAlgorithmMismatch => {
                formatter.write_str("signature digest algorithm does not match archive")
            }
            Self::DigestMismatch => {
                formatter.write_str("signature digest does not match archive digest")
            }
            Self::InvalidSignatureEncoding => {
                formatter.write_str("signature has invalid hexadecimal encoding")
            }
            Self::CryptographicVerificationFailed => {
                formatter.write_str("Ed25519 cryptographic verification failed")
            }
        }
    }
}

impl std::error::Error for ArchiveVerificationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_digest::{ArchiveDigest, DigestAlgorithm};
    use crate::archive_signing::sign_archive_digest;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn fixture() -> (ArchiveDigest, SigningKey) {
        let digest = ArchiveDigest::calculate(
            &json!({
                "project": "VERITAS-RS",
                "artifact": "test"
            }),
            DigestAlgorithm::Sha256,
        )
        .unwrap();

        let key = SigningKey::from_bytes(&[9u8; 32]);

        (digest, key)
    }

    #[test]
    fn verifies_valid_signature() {
        let (digest, key) = fixture();

        let record =
            sign_archive_digest(&digest, "verification-key", &key).unwrap();

        let result = verify_archive_signature(
            &digest,
            &record,
            &key.verifying_key(),
        )
        .unwrap();

        assert!(result.valid);
        assert_eq!(result.key_id, "verification-key");
    }

    #[test]
    fn rejects_wrong_public_key() {
        let (digest, signing_key) = fixture();

        let record =
            sign_archive_digest(&digest, "verification-key", &signing_key)
                .unwrap();

        let wrong_key = SigningKey::from_bytes(&[10u8; 32]);

        let result = verify_archive_signature(
            &digest,
            &record,
            &wrong_key.verifying_key(),
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveVerificationError::CryptographicVerificationFailed
        );
    }

    #[test]
    fn rejects_modified_digest() {
        let (digest, key) = fixture();

        let record =
            sign_archive_digest(&digest, "verification-key", &key).unwrap();

        let mut modified = digest.clone();
        modified.digest_hex = "a".repeat(64);

        let result = verify_archive_signature(
            &modified,
            &record,
            &key.verifying_key(),
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveVerificationError::DigestMismatch
        );
    }

    #[test]
    fn rejects_corrupted_signature() {
        let (digest, key) = fixture();

        let mut record =
            sign_archive_digest(&digest, "verification-key", &key).unwrap();

        record.signature_hex = "00".repeat(64);

        let result = verify_archive_signature(
            &digest,
            &record,
            &key.verifying_key(),
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveVerificationError::CryptographicVerificationFailed
        );
    }

    #[test]
    fn rejects_invalid_signature_encoding() {
        let (digest, key) = fixture();

        let mut record =
            sign_archive_digest(&digest, "verification-key", &key).unwrap();

        record.signature_hex = "xyz".to_string();

        let result = verify_archive_signature(
            &digest,
            &record,
            &key.verifying_key(),
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveVerificationError::InvalidRecord(
                "signature must contain lowercase hexadecimal characters"
                    .to_string()
            )
        );
    }
}
