use serde::{Deserialize, Serialize};
use std::fmt;

use crate::canonicalization::{
    canonicalize,
    CanonicalizationError,
};
use crate::content_digest::{
    digest_canonical,
    ContentDigest,
    DigestError,
};
use crate::signed_content::{
    SignedContent,
    SignedContentError,
};
use crate::strict_json::{
    parse_strict_json,
    StrictJsonError,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactVerificationReport {
    pub valid: bool,
    pub digest: String,
    pub canonical_size: usize,
    pub signature_verified: bool,
    pub verification_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactVerificationError {
    Json(String),
    Canonicalization(String),
    Digest(String),
    Signature(String),
}

impl fmt::Display for ArtifactVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(message) => {
                write!(f, "artifact JSON validation failed: {message}")
            }
            Self::Canonicalization(message) => {
                write!(f, "artifact canonicalization failed: {message}")
            }
            Self::Digest(message) => {
                write!(f, "artifact digest failed: {message}")
            }
            Self::Signature(message) => {
                write!(f, "artifact signature verification failed: {message}")
            }
        }
    }
}

impl std::error::Error for ArtifactVerificationError {}

impl From<StrictJsonError> for ArtifactVerificationError {
    fn from(value: StrictJsonError) -> Self {
        Self::Json(value.to_string())
    }
}

impl From<CanonicalizationError> for ArtifactVerificationError {
    fn from(value: CanonicalizationError) -> Self {
        Self::Canonicalization(value.to_string())
    }
}

impl From<DigestError> for ArtifactVerificationError {
    fn from(value: DigestError) -> Self {
        Self::Digest(value.to_string())
    }
}

impl From<SignedContentError> for ArtifactVerificationError {
    fn from(value: SignedContentError) -> Self {
        Self::Signature(value.to_string())
    }
}

pub fn verify_artifact(
    json_bytes: &[u8],
    envelope: &SignedContent,
) -> Result<ArtifactVerificationReport, ArtifactVerificationError> {
    let value = parse_strict_json(json_bytes)?;

    let canonical = canonicalize(&value)?;
    let digest: ContentDigest = digest_canonical(&value)?;

    envelope.verify(&value)?;

    Ok(ArtifactVerificationReport {
        valid: true,
        digest: digest.to_string(),
        canonical_size: canonical.len(),
        signature_verified: true,
        verification_version: 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    #[test]
    fn verifies_signed_artifact() {
        let signing_key = SigningKey::from_bytes(&[91u8; 32]);

        let value = json!({
            "artifact": "VERITAS-RS",
            "version": 1
        });

        let envelope =
            SignedContent::sign(&value, &signing_key).unwrap();

        let bytes = serde_json::to_vec(&value).unwrap();

        let report = verify_artifact(&bytes, &envelope).unwrap();

        assert!(report.valid);
        assert!(report.signature_verified);
        assert_eq!(report.verification_version, 1);
        assert!(report.canonical_size > 0);
        assert!(!report.digest.is_empty());
    }

    #[test]
    fn rejects_duplicate_json_keys() {
        let signing_key = SigningKey::from_bytes(&[92u8; 32]);
        let value = json!({"artifact": "test"});

        let envelope =
            SignedContent::sign(&value, &signing_key).unwrap();

        let bytes = br#"{"artifact":"first","artifact":"second"}"#;

        assert!(matches!(
            verify_artifact(bytes, &envelope),
            Err(ArtifactVerificationError::Json(_))
        ));
    }

    #[test]
    fn rejects_tampered_artifact() {
        let signing_key = SigningKey::from_bytes(&[93u8; 32]);

        let original = json!({"accuracy": 0.95});
        let envelope =
            SignedContent::sign(&original, &signing_key).unwrap();

        let tampered = br#"{"accuracy":0.99}"#;

        assert!(matches!(
            verify_artifact(tampered, &envelope),
            Err(ArtifactVerificationError::Signature(_))
                | Err(ArtifactVerificationError::Digest(_))
        ));
    }

    #[test]
    fn rejects_invalid_json() {
        let signing_key = SigningKey::from_bytes(&[94u8; 32]);
        let value = json!({"valid": true});

        let envelope =
            SignedContent::sign(&value, &signing_key).unwrap();

        assert!(verify_artifact(b"{invalid}", &envelope).is_err());
    }

    #[test]
    fn accepts_different_json_key_order() {
        let signing_key = SigningKey::from_bytes(&[95u8; 32]);

        let value = json!({
            "alpha": 1,
            "beta": 2,
            "gamma": 3
        });

        let envelope =
            SignedContent::sign(&value, &signing_key).unwrap();

        let bytes = br#"{"gamma":3,"alpha":1,"beta":2}"#;

        let report = verify_artifact(bytes, &envelope).unwrap();

        assert!(report.valid);
    }
}
