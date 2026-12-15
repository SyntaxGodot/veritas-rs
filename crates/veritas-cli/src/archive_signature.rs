//! Digital signature data model for VERITAS archive artifacts.
//!
//! This module defines the portable representation of a signature.
//! Cryptographic signing and verification are implemented separately.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Identifier for supported digital signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    Ed25519,
}

impl SignatureAlgorithm {
    /// Returns the stable algorithm identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
        }
    }
}

impl fmt::Display for SignatureAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A digital signature attached to an archive digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSignature {
    /// Signature schema version.
    pub schema_version: u32,

    /// Signature algorithm.
    pub algorithm: SignatureAlgorithm,

    /// Identifier of the public key used for verification.
    pub key_id: String,

    /// Digest algorithm identifier.
    pub digest_algorithm: String,

    /// Digest of the canonical archive content.
    pub digest_hex: String,

    /// Signature bytes encoded as lowercase hexadecimal.
    pub signature_hex: String,

    /// Optional UTC timestamp in RFC 3339 format.
    pub signed_at: Option<String>,
}

impl ArchiveSignature {
    /// Current signature record schema version.
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// Creates a signature record.
    pub fn new(
        algorithm: SignatureAlgorithm,
        key_id: impl Into<String>,
        digest_algorithm: impl Into<String>,
        digest_hex: impl Into<String>,
        signature_hex: impl Into<String>,
    ) -> Result<Self, ArchiveSignatureError> {
        let record = Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            algorithm,
            key_id: key_id.into(),
            digest_algorithm: digest_algorithm.into(),
            digest_hex: digest_hex.into(),
            signature_hex: signature_hex.into(),
            signed_at: None,
        };

        record.validate()?;
        Ok(record)
    }

    /// Sets the signing timestamp.
    ///
    /// The caller is responsible for supplying an RFC 3339 UTC timestamp.
    pub fn with_signed_at(
        mut self,
        timestamp: impl Into<String>,
    ) -> Result<Self, ArchiveSignatureError> {
        self.signed_at = Some(timestamp.into());
        self.validate()?;
        Ok(self)
    }

    /// Validates the structural integrity of this record.
    pub fn validate(&self) -> Result<(), ArchiveSignatureError> {
        if self.schema_version != Self::CURRENT_SCHEMA_VERSION {
            return Err(ArchiveSignatureError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.key_id.trim().is_empty() {
            return Err(ArchiveSignatureError::EmptyKeyId);
        }

        if self.digest_algorithm.trim().is_empty() {
            return Err(ArchiveSignatureError::EmptyDigestAlgorithm);
        }

        if !is_lowercase_hex(&self.digest_hex) {
            return Err(ArchiveSignatureError::InvalidDigestHex);
        }

        if !is_lowercase_hex(&self.signature_hex) {
            return Err(ArchiveSignatureError::InvalidSignatureHex);
        }

        if let Some(timestamp) = &self.signed_at {
            if timestamp.trim().is_empty() {
                return Err(ArchiveSignatureError::EmptyTimestamp);
            }
        }

        Ok(())
    }
}

/// Structural validation errors for signature records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveSignatureError {
    UnsupportedSchemaVersion(u32),
    EmptyKeyId,
    EmptyDigestAlgorithm,
    InvalidDigestHex,
    InvalidSignatureHex,
    EmptyTimestamp,
}

impl fmt::Display for ArchiveSignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported signature schema version: {version}")
            }
            Self::EmptyKeyId => formatter.write_str("signature key identifier is empty"),
            Self::EmptyDigestAlgorithm => {
                formatter.write_str("digest algorithm identifier is empty")
            }
            Self::InvalidDigestHex => {
                formatter.write_str("digest must contain lowercase hexadecimal characters")
            }
            Self::InvalidSignatureHex => {
                formatter.write_str("signature must contain lowercase hexadecimal characters")
            }
            Self::EmptyTimestamp => {
                formatter.write_str("signing timestamp cannot be empty")
            }
        }
    }
}

impl std::error::Error for ArchiveSignatureError {}

fn is_lowercase_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() % 2 == 0
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_valid_signature_record() {
        let record = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "research-key-001",
            "sha256",
            "a1".repeat(32),
            "b2".repeat(64),
        )
        .unwrap();

        assert_eq!(record.schema_version, 1);
        assert_eq!(record.algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(record.key_id, "research-key-001");
    }

    #[test]
    fn rejects_empty_key_identifier() {
        let result = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "",
            "sha256",
            "a1".repeat(32),
            "b2".repeat(64),
        );

        assert_eq!(result.unwrap_err(), ArchiveSignatureError::EmptyKeyId);
    }

    #[test]
    fn rejects_invalid_digest_hex() {
        let result = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "key-001",
            "sha256",
            "not-a-digest",
            "b2".repeat(64),
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveSignatureError::InvalidDigestHex
        );
    }

    #[test]
    fn rejects_invalid_signature_hex() {
        let result = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "key-001",
            "sha256",
            "a1".repeat(32),
            "XYZ",
        );

        assert_eq!(
            result.unwrap_err(),
            ArchiveSignatureError::InvalidSignatureHex
        );
    }

    #[test]
    fn supports_optional_timestamp() {
        let record = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "key-001",
            "sha256",
            "a1".repeat(32),
            "b2".repeat(64),
        )
        .unwrap()
        .with_signed_at("2026-12-15T20:00:00Z")
        .unwrap();

        assert_eq!(
            record.signed_at.as_deref(),
            Some("2026-12-15T20:00:00Z")
        );
    }

    #[test]
    fn serializes_and_deserializes() {
        let record = ArchiveSignature::new(
            SignatureAlgorithm::Ed25519,
            "key-001",
            "sha256",
            "a1".repeat(32),
            "b2".repeat(64),
        )
        .unwrap();

        let json = serde_json::to_string(&record).unwrap();
        let restored: ArchiveSignature = serde_json::from_str(&json).unwrap();

        assert_eq!(record, restored);
    }

    #[test]
    fn exposes_stable_algorithm_name() {
        assert_eq!(SignatureAlgorithm::Ed25519.as_str(), "ed25519");
    }
}
