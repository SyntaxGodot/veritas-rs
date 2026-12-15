use serde::{Deserialize, Serialize};
use std::fmt;

/// Current supported archive signature envelope version.
pub const ARCHIVE_SIGNATURE_ENVELOPE_VERSION: u16 = 1;

/// Maximum accepted signature size.
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Maximum accepted archive identifier length.
pub const MAX_ARCHIVE_ID_LENGTH: usize = 128;

/// Maximum accepted encoded signature envelope size.
pub const MAX_ENVELOPE_SIZE: usize = 1024 * 1024;

/// Hash algorithm used to identify the signed archive digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveDigestAlgorithm {
    /// SHA-256 digest.
    Sha256,

    /// BLAKE3 digest.
    Blake3,
}

impl ArchiveDigestAlgorithm {
    /// Returns the expected digest length in bytes.
    pub fn digest_length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Blake3 => 32,
        }
    }

    /// Returns the canonical algorithm identifier.
    pub fn identifier(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }
}

/// Digest of the archive payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDigest {
    /// Digest algorithm.
    pub algorithm: ArchiveDigestAlgorithm,

    /// Raw digest bytes.
    pub value: Vec<u8>,
}

impl ArchiveDigest {
    /// Creates a digest after checking its length.
    pub fn new(
        algorithm: ArchiveDigestAlgorithm,
        value: Vec<u8>,
    ) -> Result<Self, ArchiveSignatureEnvelopeError> {
        if value.len() != algorithm.digest_length() {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidDigestLength
            );
        }

        Ok(Self { algorithm, value })
    }

    /// Returns the digest as lowercase hexadecimal.
    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(self.value.len() * 2);

        for byte in &self.value {
            use std::fmt::Write;
            let _ = write!(&mut output, "{byte:02x}");
        }

        output
    }

    /// Validates the digest representation.
    pub fn validate(&self) -> Result<(), ArchiveSignatureEnvelopeError> {
        if self.value.len() != self.algorithm.digest_length() {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidDigestLength
            );
        }

        Ok(())
    }
}

/// Supported signature algorithm identifiers.
///
/// Algorithm identifiers are explicit strings to prevent silent fallback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveSignatureAlgorithm {
    /// Ed25519 signature algorithm.
    Ed25519,

    /// ECDSA using the P-256 curve and SHA-256.
    EcdsaP256Sha256,
}

impl ArchiveSignatureAlgorithm {
    /// Returns the canonical algorithm identifier.
    pub fn identifier(&self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }

    /// Returns true if the signature length is structurally valid.
    pub fn accepts_signature_length(&self, length: usize) -> bool {
        match self {
            Self::Ed25519 => length == 64,
            Self::EcdsaP256Sha256 => length == 64 || length == 72,
        }
    }
}

/// Signature envelope for an archived VERITAS-RS artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSignatureEnvelope {
    /// Envelope format version.
    pub version: u16,

    /// Unique archive identifier.
    pub archive_id: String,

    /// Signing key identifier.
    pub key_id: String,

    /// Signature algorithm.
    pub signature_algorithm: ArchiveSignatureAlgorithm,

    /// Digest of the archive payload.
    pub archive_digest: ArchiveDigest,

    /// Raw signature bytes.
    pub signature: Vec<u8>,

    /// Unix timestamp when the envelope was created.
    pub created_at_unix: i64,

    /// Optional signature context or domain identifier.
    pub context: Option<String>,
}

/// Validation errors for signature envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveSignatureEnvelopeError {
    /// Unsupported envelope version.
    UnsupportedVersion,

    /// Invalid archive identifier.
    InvalidArchiveId,

    /// Invalid key identifier.
    InvalidKeyId,

    /// Signature is empty or too large.
    InvalidSignatureLength,

    /// Digest has an incorrect length.
    InvalidDigestLength,

    /// Timestamp is negative.
    InvalidTimestamp,

    /// Context is malformed or too long.
    InvalidContext,

    /// Signature length does not match the selected algorithm.
    AlgorithmLengthMismatch,

    /// Serialized envelope exceeds the configured maximum.
    EnvelopeTooLarge,
}

impl fmt::Display for ArchiveSignatureEnvelopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnsupportedVersion => "Unsupported envelope version",
            Self::InvalidArchiveId => "Invalid archive identifier",
            Self::InvalidKeyId => "Invalid signing key identifier",
            Self::InvalidSignatureLength => "Invalid signature length",
            Self::InvalidDigestLength => "Invalid archive digest length",
            Self::InvalidTimestamp => "Invalid creation timestamp",
            Self::InvalidContext => "Invalid signature context",
            Self::AlgorithmLengthMismatch => {
                "Signature length does not match algorithm"
            }
            Self::EnvelopeTooLarge => "Signature envelope is too large",
        };

        formatter.write_str(message)
    }
}

impl std::error::Error for ArchiveSignatureEnvelopeError {}

impl ArchiveSignatureEnvelope {
    /// Creates a new signature envelope.
    pub fn new(
        archive_id: String,
        key_id: String,
        signature_algorithm: ArchiveSignatureAlgorithm,
        archive_digest: ArchiveDigest,
        signature: Vec<u8>,
        created_at_unix: i64,
    ) -> Result<Self, ArchiveSignatureEnvelopeError> {
        let envelope = Self {
            version: ARCHIVE_SIGNATURE_ENVELOPE_VERSION,
            archive_id,
            key_id,
            signature_algorithm,
            archive_digest,
            signature,
            created_at_unix,
            context: Some("VERITAS-RS-ARCHIVE-V1".to_owned()),
        };

        envelope.validate()?;
        Ok(envelope)
    }

    /// Validates all envelope fields.
    pub fn validate(
        &self,
    ) -> Result<(), ArchiveSignatureEnvelopeError> {
        if self.version != ARCHIVE_SIGNATURE_ENVELOPE_VERSION {
            return Err(
                ArchiveSignatureEnvelopeError::UnsupportedVersion
            );
        }

        if !valid_identifier(
            &self.archive_id,
            MAX_ARCHIVE_ID_LENGTH,
        ) {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidArchiveId
            );
        }

        if !valid_identifier(&self.key_id, 128) {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidKeyId
            );
        }

        if self.signature.is_empty()
            || self.signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidSignatureLength
            );
        }

        if !self.signature_algorithm
            .accepts_signature_length(self.signature.len())
        {
            return Err(
                ArchiveSignatureEnvelopeError::AlgorithmLengthMismatch
            );
        }

        self.archive_digest.validate()?;

        if self.created_at_unix < 0 {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidTimestamp
            );
        }

        if self.context.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 128
                || !value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || byte == b'-'
                        || byte == b'_'
                        || byte == b'.'
                })
        }) {
            return Err(
                ArchiveSignatureEnvelopeError::InvalidContext
            );
        }

        Ok(())
    }

    /// Serializes the envelope to JSON with a size limit.
    pub fn to_json(
        &self,
    ) -> Result<String, ArchiveSignatureEnvelopeError> {
        self.validate()?;

        let encoded = serde_json::to_string(self)
            .map_err(|_| {
                ArchiveSignatureEnvelopeError::EnvelopeTooLarge
            })?;

        if encoded.len() > MAX_ENVELOPE_SIZE {
            return Err(
                ArchiveSignatureEnvelopeError::EnvelopeTooLarge
            );
        }

        Ok(encoded)
    }

    /// Deserializes an envelope from JSON with a size limit.
    pub fn from_json(
        encoded: &str,
    ) -> Result<Self, ArchiveSignatureEnvelopeError> {
        if encoded.len() > MAX_ENVELOPE_SIZE {
            return Err(
                ArchiveSignatureEnvelopeError::EnvelopeTooLarge
            );
        }

        let envelope: Self = serde_json::from_str(encoded)
            .map_err(|_| {
                ArchiveSignatureEnvelopeError::UnsupportedVersion
            })?;

        envelope.validate()?;
        Ok(envelope)
    }
}

/// Validates a conservative ASCII identifier.
fn valid_identifier(value: &str, max_length: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_length
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'_'
                || byte == b'.'
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest() -> ArchiveDigest {
        ArchiveDigest::new(
            ArchiveDigestAlgorithm::Sha256,
            vec![0x42; 32],
        )
        .unwrap()
    }

    fn sample_envelope() -> ArchiveSignatureEnvelope {
        ArchiveSignatureEnvelope::new(
            "archive-001".to_owned(),
            "research-key-001".to_owned(),
            ArchiveSignatureAlgorithm::Ed25519,
            sample_digest(),
            vec![0xAB; 64],
            1_800_000_000,
        )
        .unwrap()
    }

    #[test]
    fn creates_valid_ed25519_envelope() {
        assert!(sample_envelope().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_archive_identifier() {
        let mut envelope = sample_envelope();
        envelope.archive_id = "../archive".to_owned();

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::InvalidArchiveId)
        );
    }

    #[test]
    fn rejects_invalid_key_identifier() {
        let mut envelope = sample_envelope();
        envelope.key_id = String::new();

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::InvalidKeyId)
        );
    }

    #[test]
    fn rejects_empty_signature() {
        let mut envelope = sample_envelope();
        envelope.signature.clear();

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::InvalidSignatureLength)
        );
    }

    #[test]
    fn rejects_invalid_ed25519_signature_length() {
        let mut envelope = sample_envelope();
        envelope.signature = vec![0xAB; 32];

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::AlgorithmLengthMismatch)
        );
    }

    #[test]
    fn rejects_invalid_digest_length() {
        assert_eq!(
            ArchiveDigest::new(
                ArchiveDigestAlgorithm::Sha256,
                vec![0; 16],
            ),
            Err(ArchiveSignatureEnvelopeError::InvalidDigestLength)
        );
    }

    #[test]
    fn rejects_negative_timestamp() {
        let mut envelope = sample_envelope();
        envelope.created_at_unix = -1;

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::InvalidTimestamp)
        );
    }

    #[test]
    fn rejects_unknown_version() {
        let mut envelope = sample_envelope();
        envelope.version = 99;

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::UnsupportedVersion)
        );
    }

    #[test]
    fn accepts_p256_signature_length() {
        let envelope = ArchiveSignatureEnvelope::new(
            "archive-001".to_owned(),
            "research-key-001".to_owned(),
            ArchiveSignatureAlgorithm::EcdsaP256Sha256,
            sample_digest(),
            vec![0xAB; 64],
            1_800_000_000,
        );

        assert!(envelope.is_ok());
    }

    #[test]
    fn serializes_and_deserializes_envelope() {
        let envelope = sample_envelope();
        let json = envelope.to_json().unwrap();

        let restored =
            ArchiveSignatureEnvelope::from_json(&json).unwrap();

        assert_eq!(envelope, restored);
    }

    #[test]
    fn digest_hex_has_expected_length() {
        let digest = sample_digest();

        assert_eq!(digest.to_hex().len(), 64);
    }

    #[test]
    fn rejects_invalid_context() {
        let mut envelope = sample_envelope();
        envelope.context = Some("../invalid".to_owned());

        assert_eq!(
            envelope.validate(),
            Err(ArchiveSignatureEnvelopeError::InvalidContext)
        );
    }
}
