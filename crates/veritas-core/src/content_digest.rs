use crate::canonicalization::CanonicalBytes;
use std::fmt;

const DIGEST_DOMAIN: &[u8] = b"VERITAS-RS:CONTENT-DIGEST:";
const DIGEST_VERSION: u8 = 1;
const ALGORITHM_NAME: &str = "blake3";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestError {
    UnsupportedVersion(u8),
    InvalidEncoding,
    InvalidLength,
}

impl fmt::Display for DigestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported digest version: {version}")
            }
            Self::InvalidEncoding => {
                write!(formatter, "invalid digest hexadecimal encoding")
            }
            Self::InvalidLength => {
                write!(formatter, "invalid digest length")
            }
        }
    }
}

impl std::error::Error for DigestError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContentDigest {
    version: u8,
    algorithm: String,
    value: [u8; 32],
}

impl ContentDigest {
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.value
    }

    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(64);

        for byte in self.value {
            use std::fmt::Write;

            let _ = write!(&mut output, "{byte:02x}");
        }

        output
    }

    pub fn identifier(&self) -> String {
        format!(
            "v{}:{}:{}",
            self.version,
            self.algorithm,
            self.to_hex()
        )
    }

    pub fn parse(identifier: &str) -> Result<Self, DigestError> {
        let mut parts = identifier.split(':');

        let version_part = parts.next().ok_or(DigestError::InvalidEncoding)?;
        let algorithm = parts.next().ok_or(DigestError::InvalidEncoding)?;
        let hexadecimal = parts.next().ok_or(DigestError::InvalidEncoding)?;

        if parts.next().is_some() {
            return Err(DigestError::InvalidEncoding);
        }

        let version_text = version_part
            .strip_prefix('v')
            .ok_or(DigestError::InvalidEncoding)?;

        let version = version_text
            .parse::<u8>()
            .map_err(|_| DigestError::InvalidEncoding)?;

        if version != DIGEST_VERSION {
            return Err(DigestError::UnsupportedVersion(version));
        }

        if algorithm != ALGORITHM_NAME {
            return Err(DigestError::InvalidEncoding);
        }

        if hexadecimal.len() != 64 {
            return Err(DigestError::InvalidLength);
        }

        let mut value = [0u8; 32];

        for (index, byte) in value.iter_mut().enumerate() {
            let start = index * 2;
            let end = start + 2;

            *byte = u8::from_str_radix(&hexadecimal[start..end], 16)
                .map_err(|_| DigestError::InvalidEncoding)?;
        }

        Ok(Self {
            version,
            algorithm: algorithm.to_owned(),
            value,
        })
    }
}

pub fn digest_canonical(
    canonical: &CanonicalBytes,
) -> ContentDigest {
    let mut hasher = blake3::Hasher::new();

    hasher.update(DIGEST_DOMAIN);
    hasher.update(&[DIGEST_VERSION]);
    hasher.update(ALGORITHM_NAME.as_bytes());
    hasher.update(&[0]);
    hasher.update(canonical.as_bytes());

    ContentDigest {
        version: DIGEST_VERSION,
        algorithm: ALGORITHM_NAME.to_owned(),
        value: *hasher.finalize().as_bytes(),
    }
}

pub fn verify_canonical_digest(
    canonical: &CanonicalBytes,
    expected: &ContentDigest,
) -> bool {
    let actual = digest_canonical(canonical);

    actual == *expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonicalization::canonicalize;
    use serde_json::json;

    #[test]
    fn identical_canonical_content_has_identical_digest() {
        let value = json!({"name": "veritas", "version": 1});
        let canonical = canonicalize(&value).unwrap();

        let first = digest_canonical(&canonical);
        let second = digest_canonical(&canonical);

        assert_eq!(first, second);
    }

    #[test]
    fn different_content_has_different_digest() {
        let first = canonicalize(&json!({"value": 1})).unwrap();
        let second = canonicalize(&json!({"value": 2})).unwrap();

        assert_ne!(
            digest_canonical(&first),
            digest_canonical(&second)
        );
    }

    #[test]
    fn digest_identifier_round_trips() {
        let canonical = canonicalize(&json!({"artifact": "test"})).unwrap();
        let digest = digest_canonical(&canonical);

        let parsed = ContentDigest::parse(&digest.identifier()).unwrap();

        assert_eq!(digest, parsed);
    }

    #[test]
    fn malformed_digest_is_rejected() {
        assert_eq!(
            ContentDigest::parse("invalid"),
            Err(DigestError::InvalidEncoding)
        );
    }

    #[test]
    fn unsupported_version_is_rejected() {
        assert_eq!(
            ContentDigest::parse("v2:blake3:0000000000000000000000000000000000000000000000000000000000000000"),
            Err(DigestError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn digest_verification_detects_modified_content() {
        let original = canonicalize(&json!({"payload": "original"})).unwrap();
        let modified = canonicalize(&json!({"payload": "modified"})).unwrap();

        let expected = digest_canonical(&original);

        assert!(verify_canonical_digest(&original, &expected));
        assert!(!verify_canonical_digest(&modified, &expected));
    }
}
