use crate::archive_canonical::{
    canonical_serialize,
    CanonicalSerializationError,
    CANONICAL_FORMAT_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// SHA-256 algorithm identifier.
pub const SHA256_ALGORITHM: &str = "sha256";

/// Versioned SHA-256 fingerprint of canonical archive data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSha256Fingerprint {
    pub algorithm: String,
    pub canonical_format: String,
    pub digest_hex: String,
    pub content_size_bytes: usize,
}

impl ArchiveSha256Fingerprint {
    /// Generate a fingerprint from a serializable archive value.
    pub fn calculate<T: Serialize>(
        value: &T,
    ) -> Result<Self, ArchiveSha256Error> {
        let canonical_bytes = canonical_serialize(value)
            .map_err(ArchiveSha256Error::Canonicalization)?;

        let digest = Sha256::digest(&canonical_bytes);

        Ok(Self {
            algorithm: SHA256_ALGORITHM.to_owned(),
            canonical_format: CANONICAL_FORMAT_VERSION.to_owned(),
            digest_hex: encode_hex(&digest),
            content_size_bytes: canonical_bytes.len(),
        })
    }

    /// Verify that the supplied value matches this fingerprint.
    pub fn verify<T: Serialize>(
        &self,
        value: &T,
    ) -> Result<bool, ArchiveSha256Error> {
        if self.algorithm != SHA256_ALGORITHM {
            return Err(ArchiveSha256Error::UnsupportedAlgorithm(
                self.algorithm.clone(),
            ));
        }

        if self.canonical_format != CANONICAL_FORMAT_VERSION {
            return Err(ArchiveSha256Error::UnsupportedCanonicalFormat(
                self.canonical_format.clone(),
            ));
        }

        let current = Self::calculate(value)?;

        Ok(self.digest_hex == current.digest_hex
            && self.content_size_bytes == current.content_size_bytes)
    }

    /// Return the hexadecimal digest.
    pub fn digest(&self) -> &str {
        &self.digest_hex
    }
}

/// Errors produced by SHA-256 fingerprint operations.
#[derive(Debug)]
pub enum ArchiveSha256Error {
    Canonicalization(CanonicalSerializationError),
    UnsupportedAlgorithm(String),
    UnsupportedCanonicalFormat(String),
}

impl fmt::Display for ArchiveSha256Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canonicalization(error) => {
                write!(formatter, "canonicalization failed: {error}")
            }
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(formatter, "unsupported digest algorithm: {algorithm}")
            }
            Self::UnsupportedCanonicalFormat(version) => {
                write!(
                    formatter,
                    "unsupported canonical format: {version}"
                )
            }
        }
    }
}

impl std::error::Error for ArchiveSha256Error {}

/// Hash arbitrary bytes with SHA-256.
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// Encode bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_sha256_empty_input_test_vector() {
        let digest = sha256_bytes(b"");

        assert_eq!(
            encode_hex(&digest),
            "e3b0c44298fc1c149afbf4c8996fb924\
             27ae41e4649b934ca495991b7852b855".replace(' ', "")
        );
    }

    #[test]
    fn matches_sha256_abc_test_vector() {
        let digest = sha256_bytes(b"abc");

        assert_eq!(
            encode_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223\
             b00361a396177a9cb410ff61f20015ad".replace(' ', "")
        );
    }

    #[test]
    fn calculates_deterministic_fingerprint() {
        let value = json!({
            "project": "VERITAS-RS",
            "version": 1
        });

        let first = ArchiveSha256Fingerprint::calculate(&value).unwrap();
        let second = ArchiveSha256Fingerprint::calculate(&value).unwrap();

        assert_eq!(first, second);
        assert_eq!(first.digest_hex.len(), 64);
        assert_eq!(first.algorithm, SHA256_ALGORITHM);
    }

    #[test]
    fn verifies_unchanged_content() {
        let value = json!({
            "records": 100,
            "invalid": 2
        });

        let fingerprint =
            ArchiveSha256Fingerprint::calculate(&value).unwrap();

        assert!(fingerprint.verify(&value).unwrap());
    }

    #[test]
    fn detects_modified_content() {
        let original = json!({"records": 100});
        let modified = json!({"records": 101});

        let fingerprint =
            ArchiveSha256Fingerprint::calculate(&original).unwrap();

        assert!(!fingerprint.verify(&modified).unwrap());
    }

    #[test]
    fn verifies_equivalent_object_key_order() {
        let first = json!({
            "a": 1,
            "b": 2
        });

        let second = json!({
            "b": 2,
            "a": 1
        });

        let fingerprint =
            ArchiveSha256Fingerprint::calculate(&first).unwrap();

        assert!(fingerprint.verify(&second).unwrap());
    }

    #[test]
    fn rejects_unknown_algorithm() {
        let value = json!({"records": 10});

        let mut fingerprint =
            ArchiveSha256Fingerprint::calculate(&value).unwrap();

        fingerprint.algorithm = "unknown".to_owned();

        assert!(matches!(
            fingerprint.verify(&value),
            Err(ArchiveSha256Error::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn rejects_unknown_canonical_format() {
        let value = json!({"records": 10});

        let mut fingerprint =
            ArchiveSha256Fingerprint::calculate(&value).unwrap();

        fingerprint.canonical_format = "unknown-v9".to_owned();

        assert!(matches!(
            fingerprint.verify(&value),
            Err(ArchiveSha256Error::UnsupportedCanonicalFormat(_))
        ));
    }

    #[test]
    fn fingerprint_roundtrip_json() {
        let value = json!({"records": 100});

        let fingerprint =
            ArchiveSha256Fingerprint::calculate(&value).unwrap();

        let serialized = serde_json::to_string(&fingerprint).unwrap();

        let restored: ArchiveSha256Fingerprint =
            serde_json::from_str(&serialized).unwrap();

        assert_eq!(fingerprint, restored);
    }
}
