use std::fmt;

const FINGERPRINT_DOMAIN: &[u8] = b"VERITAS-RS:PUBLIC-KEY-FINGERPRINT:";
const FINGERPRINT_VERSION: u8 = 1;
const MAX_KEY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    Ed25519,
    EcdsaP256Sha256,
}

impl KeyAlgorithm {
    pub fn identifier(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FingerprintError {
    EmptyKey,
    KeyTooLarge,
    UnsupportedVersion(u8),
    InvalidEncoding,
    InvalidLength,
    AlgorithmMismatch,
}

impl fmt::Display for FingerprintError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => write!(formatter, "public key is empty"),
            Self::KeyTooLarge => write!(formatter, "public key exceeds size limit"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported fingerprint version: {version}")
            }
            Self::InvalidEncoding => write!(formatter, "invalid fingerprint encoding"),
            Self::InvalidLength => write!(formatter, "invalid fingerprint length"),
            Self::AlgorithmMismatch => write!(formatter, "key algorithm mismatch"),
        }
    }
}

impl std::error::Error for FingerprintError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyFingerprint {
    version: u8,
    algorithm: KeyAlgorithm,
    digest: [u8; 32],
}

impl KeyFingerprint {
    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(64);

        for byte in self.digest {
            use std::fmt::Write;
            let _ = write!(&mut output, "{byte:02x}");
        }

        output
    }

    pub fn identifier(&self) -> String {
        format!(
            "v{}:{}:{}",
            self.version,
            self.algorithm.identifier(),
            self.to_hex()
        )
    }

    pub fn parse(value: &str) -> Result<Self, FingerprintError> {
        let mut parts = value.split(':');

        let version_part = parts.next().ok_or(FingerprintError::InvalidEncoding)?;
        let algorithm_part = parts.next().ok_or(FingerprintError::InvalidEncoding)?;
        let digest_part = parts.next().ok_or(FingerprintError::InvalidEncoding)?;

        if parts.next().is_some() {
            return Err(FingerprintError::InvalidEncoding);
        }

        let version = version_part
            .strip_prefix('v')
            .ok_or(FingerprintError::InvalidEncoding)?
            .parse::<u8>()
            .map_err(|_| FingerprintError::InvalidEncoding)?;

        if version != FINGERPRINT_VERSION {
            return Err(FingerprintError::UnsupportedVersion(version));
        }

        let algorithm = match algorithm_part {
            "ed25519" => KeyAlgorithm::Ed25519,
            "ecdsa-p256-sha256" => KeyAlgorithm::EcdsaP256Sha256,
            _ => return Err(FingerprintError::InvalidEncoding),
        };

        if digest_part.len() != 64 {
            return Err(FingerprintError::InvalidLength);
        }

        let mut digest = [0u8; 32];

        for (index, byte) in digest.iter_mut().enumerate() {
            let offset = index * 2;

            *byte = u8::from_str_radix(
                &digest_part[offset..offset + 2],
                16,
            )
            .map_err(|_| FingerprintError::InvalidEncoding)?;
        }

        Ok(Self {
            version,
            algorithm,
            digest,
        })
    }
}

/// Calculates a fingerprint from the supplied public-key bytes.
///
/// The caller must provide canonical public-key encoding obtained from
/// a validated algorithm-specific key parser. This function does not
/// parse keys or establish their validity.
pub fn fingerprint_public_key(
    algorithm: KeyAlgorithm,
    public_key_bytes: &[u8],
) -> Result<KeyFingerprint, FingerprintError> {
    if public_key_bytes.is_empty() {
        return Err(FingerprintError::EmptyKey);
    }

    if public_key_bytes.len() > MAX_KEY_BYTES {
        return Err(FingerprintError::KeyTooLarge);
    }

    let mut hasher = blake3::Hasher::new();

    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(&[FINGERPRINT_VERSION]);

    let algorithm_bytes = algorithm.identifier().as_bytes();
    hasher.update(&(algorithm_bytes.len() as u32).to_be_bytes());
    hasher.update(algorithm_bytes);

    hasher.update(&(public_key_bytes.len() as u64).to_be_bytes());
    hasher.update(public_key_bytes);

    Ok(KeyFingerprint {
        version: FINGERPRINT_VERSION,
        algorithm,
        digest: *hasher.finalize().as_bytes(),
    })
}

pub fn verify_fingerprint(
    algorithm: KeyAlgorithm,
    public_key_bytes: &[u8],
    expected: &KeyFingerprint,
) -> Result<bool, FingerprintError> {
    if algorithm != expected.algorithm {
        return Err(FingerprintError::AlgorithmMismatch);
    }

    let actual = fingerprint_public_key(algorithm, public_key_bytes)?;

    Ok(actual == *expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_key_material_has_identical_fingerprint() {
        let key = [7u8; 32];

        let first = fingerprint_public_key(KeyAlgorithm::Ed25519, &key).unwrap();
        let second = fingerprint_public_key(KeyAlgorithm::Ed25519, &key).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn different_key_material_has_different_fingerprint() {
        let first_key = [1u8; 32];
        let second_key = [2u8; 32];

        let first = fingerprint_public_key(KeyAlgorithm::Ed25519, &first_key).unwrap();
        let second = fingerprint_public_key(KeyAlgorithm::Ed25519, &second_key).unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn algorithms_are_domain_separated() {
        let key = [9u8; 32];

        let ed25519 = fingerprint_public_key(KeyAlgorithm::Ed25519, &key).unwrap();
        let ecdsa = fingerprint_public_key(KeyAlgorithm::EcdsaP256Sha256, &key).unwrap();

        assert_ne!(ed25519, ecdsa);
    }

    #[test]
    fn fingerprint_identifier_round_trips() {
        let key = [3u8; 32];

        let original = fingerprint_public_key(KeyAlgorithm::Ed25519, &key).unwrap();
        let parsed = KeyFingerprint::parse(&original.identifier()).unwrap();

        assert_eq!(original, parsed);
    }

    #[test]
    fn empty_key_is_rejected() {
        assert_eq!(
            fingerprint_public_key(KeyAlgorithm::Ed25519, &[]),
            Err(FingerprintError::EmptyKey)
        );
    }

    #[test]
    fn malformed_hexadecimal_is_rejected() {
        let value = format!("v1:ed25519:{}", "g".repeat(64));

        assert_eq!(
            KeyFingerprint::parse(&value),
            Err(FingerprintError::InvalidEncoding)
        );
    }

    #[test]
    fn incorrect_digest_length_is_rejected() {
        assert_eq!(
            KeyFingerprint::parse("v1:ed25519:abcd"),
            Err(FingerprintError::InvalidLength)
        );
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let value = format!("v2:ed25519:{}", "0".repeat(64));

        assert_eq!(
            KeyFingerprint::parse(&value),
            Err(FingerprintError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn fingerprint_verification_detects_modified_key() {
        let original = [4u8; 32];
        let modified = [5u8; 32];

        let expected = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            &original,
        ).unwrap();

        assert!(verify_fingerprint(
            KeyAlgorithm::Ed25519,
            &original,
            &expected,
        ).unwrap());

        assert!(!verify_fingerprint(
            KeyAlgorithm::Ed25519,
            &modified,
            &expected,
        ).unwrap());
    }

    #[test]
    fn verification_rejects_algorithm_mismatch() {
        let key = [6u8; 32];

        let expected = fingerprint_public_key(
            KeyAlgorithm::Ed25519,
            &key,
        ).unwrap();

        assert_eq!(
            verify_fingerprint(
                KeyAlgorithm::EcdsaP256Sha256,
                &key,
                &expected,
            ),
            Err(FingerprintError::AlgorithmMismatch)
        );
    }
}
