//! Ed25519 signing support for VERITAS archive digests.
//!
//! This module signs digest metadata rather than arbitrary serialized records.
//! The signed message is domain-separated to prevent cross-protocol reuse.

use ed25519_dalek::{Signer, SigningKey, Signature};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::fmt;

use crate::archive_digest::ArchiveDigest;
use crate::archive_signature::{
    ArchiveSignature,
    ArchiveSignatureError,
    SignatureAlgorithm,
};

const SIGNING_DOMAIN: &[u8] = b"VERITAS-RS:ARCHIVE-SIGNATURE:V1";

/// Generates a new Ed25519 signing key using the operating system RNG.
///
/// Store the returned secret key securely. Never commit it to source control.
pub fn generate_signing_key() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

/// Signs an archive digest and returns a portable signature record.
pub fn sign_archive_digest(
    digest: &ArchiveDigest,
    key_id: impl Into<String>,
    signing_key: &SigningKey,
) -> Result<ArchiveSignature, ArchiveSigningError> {
    validate_digest(digest)?;

    let message = signing_message(digest);
    let signature = signing_key.sign(&message);

    ArchiveSignature::new(
        SignatureAlgorithm::Ed25519,
        key_id,
        digest.algorithm.as_str(),
        digest.digest_hex.clone(),
        encode_hex(signature.to_bytes().as_ref()),
    )
    .map_err(ArchiveSigningError::InvalidSignatureRecord)
}

/// Creates the exact bytes covered by the digital signature.
pub fn signing_message(digest: &ArchiveDigest) -> Vec<u8> {
    let mut message = Vec::new();

    message.extend_from_slice(SIGNING_DOMAIN);
    message.push(0);

    append_field(&mut message, digest.algorithm.as_str().as_bytes());
    append_field(&mut message, digest.canonical_format.as_bytes());
    append_field(&mut message, digest.digest_hex.as_bytes());
    message.extend_from_slice(&digest.content_size_bytes.to_be_bytes());

    message
}

fn append_field(output: &mut Vec<u8>, field: &[u8]) {
    let length = field.len() as u64;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(field);
}

fn validate_digest(digest: &ArchiveDigest) -> Result<(), ArchiveSigningError> {
    if digest.algorithm.as_str() != "sha256" {
        return Err(ArchiveSigningError::UnsupportedDigestAlgorithm);
    }

    if digest.digest_hex.len() != 64
        || !digest
            .digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ArchiveSigningError::InvalidDigest);
    }

    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

/// Hashes a signing message for diagnostics and test assertions.
///
/// This is not the signature itself and must not be used as a substitute
/// for Ed25519 verification.
pub fn signing_message_fingerprint(digest: &ArchiveDigest) -> String {
    let hash = Sha256::digest(signing_message(digest));
    encode_hex(&hash)
}

/// Signing failures.
#[derive(Debug)]
pub enum ArchiveSigningError {
    UnsupportedDigestAlgorithm,
    InvalidDigest,
    InvalidSignatureRecord(ArchiveSignatureError),
}

impl fmt::Display for ArchiveSigningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedDigestAlgorithm => {
                formatter.write_str("unsupported archive digest algorithm")
            }
            Self::InvalidDigest => {
                formatter.write_str("archive digest is not valid SHA-256 hexadecimal")
            }
            Self::InvalidSignatureRecord(error) => {
                write!(formatter, "invalid signature record: {error}")
            }
        }
    }
}

impl std::error::Error for ArchiveSigningError {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_digest() -> ArchiveDigest {
        ArchiveDigest::calculate(
            &json!({
                "project": "VERITAS-RS",
                "artifact": "research-result"
            }),
            crate::archive_digest::DigestAlgorithm::Sha256,
        )
        .unwrap()
    }

    #[test]
    fn generates_signing_key() {
        let key = generate_signing_key();
        assert_eq!(key.verifying_key().to_bytes().len(), 32);
    }

    #[test]
    fn signs_archive_digest() {
        let digest = sample_digest();
        let key = SigningKey::from_bytes(&[7u8; 32]);

        let signature =
            sign_archive_digest(&digest, "test-key-001", &key).unwrap();

        assert_eq!(signature.algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(signature.key_id, "test-key-001");
        assert_eq!(signature.signature_hex.len(), 128);
        assert_eq!(signature.digest_hex, digest.digest_hex);
    }

    #[test]
    fn signing_message_is_deterministic() {
        let digest = sample_digest();

        assert_eq!(
            signing_message(&digest),
            signing_message(&digest)
        );
    }

    #[test]
    fn different_digests_produce_different_messages() {
        let first = sample_digest();

        let second = ArchiveDigest {
            digest_hex: "a".repeat(64),
            ..first.clone()
        };

        assert_ne!(
            signing_message(&first),
            signing_message(&second)
        );
    }

    #[test]
    fn signing_message_fingerprint_is_sha256_hex() {
        let fingerprint = signing_message_fingerprint(&sample_digest());

        assert_eq!(fingerprint.len(), 64);
        assert!(fingerprint.bytes().all(|byte| {
            byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
        }));
    }

    #[test]
    fn rejects_malformed_digest() {
        let mut digest = sample_digest();
        digest.digest_hex = "invalid".to_string();

        let key = SigningKey::from_bytes(&[7u8; 32]);

        let result = sign_archive_digest(&digest, "test-key", &key);

        assert!(matches!(
            result,
            Err(ArchiveSigningError::InvalidDigest)
        ));
    }
}
