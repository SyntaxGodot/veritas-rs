
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::{VeritasError, VeritasResult};

/// Cryptographic fingerprint metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Hashing algorithm identifier.
    pub algorithm: String,

    /// Hexadecimal digest.
    pub digest: String,

    /// Number of input bytes hashed.
    pub input_bytes: u64,

    /// Domain used to separate different fingerprint purposes.
    pub domain: String,
}

impl Fingerprint {
    /// Checks whether the fingerprint has a structurally valid format.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.algorithm != "BLAKE3" {
            return Err(VeritasError::InvalidInput(
                "Unsupported fingerprint algorithm.".to_owned(),
            ));
        }

        if self.digest.len() != 64
            || !self.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(VeritasError::InvalidInput(
                "BLAKE3 digest must contain 64 hexadecimal characters."
                    .to_owned(),
            ));
        }

        if self.domain.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Fingerprint domain cannot be empty.".to_owned(),
            ));
        }

        Ok(())
    }
}

/// Creates a BLAKE3 fingerprint from in-memory bytes.
///
/// Domain separation ensures that identical bytes hashed for different
/// purposes produce different fingerprints.
///
/// # Errors
///
/// Returns an error when the domain is empty.
pub fn fingerprint_bytes(
    data: &[u8],
    domain: &str,
) -> VeritasResult<Fingerprint> {
    validate_domain(domain)?;

    let mut hasher = blake3::Hasher::new();

    hasher.update(b"VERITAS-RS-FINGERPRINT-V1");
    hasher.update(&(domain.len() as u64).to_le_bytes());
    hasher.update(domain.as_bytes());
    hasher.update(data);

    let fingerprint = Fingerprint {
        algorithm: "BLAKE3".to_owned(),
        digest: hasher.finalize().to_hex().to_string(),
        input_bytes: data.len() as u64,
        domain: domain.to_owned(),
    };

    Ok(fingerprint)
}

/// Creates a BLAKE3 fingerprint from a serializable value.
///
/// The value is first serialized using JSON. The fingerprint therefore
/// identifies the serialized representation, not an abstract semantic
/// equivalence between arbitrary data structures.
///
/// # Errors
///
/// Returns an error if serialization fails or the domain is empty.
pub fn fingerprint_serializable<T: Serialize>(
    value: &T,
    domain: &str,
) -> VeritasResult<Fingerprint> {
    let serialized = serde_json::to_vec(value)?;

    fingerprint_bytes(&serialized, domain)
}

/// Creates a BLAKE3 fingerprint from a streaming reader.
///
/// This is suitable for large files because input is processed in
/// fixed-size chunks rather than loaded entirely into memory.
///
/// # Errors
///
/// Returns an error if reading fails or the domain is empty.
pub fn fingerprint_reader<R: Read>(
    mut reader: R,
    domain: &str,
) -> VeritasResult<Fingerprint> {
    validate_domain(domain)?;

    let mut hasher = blake3::Hasher::new();

    hasher.update(b"VERITAS-RS-FINGERPRINT-V1");
    hasher.update(&(domain.len() as u64).to_le_bytes());
    hasher.update(domain.as_bytes());

    let mut buffer = [0_u8; 64 * 1024];
    let mut total_bytes = 0_u64;

    loop {
        let bytes_read = reader.read(&mut buffer)?;

        if bytes_read == 0 {
            break;
        }

        total_bytes = total_bytes
            .checked_add(bytes_read as u64)
            .ok_or_else(|| {
                VeritasError::NumericalFailure(
                    "Fingerprint input size overflowed.".to_owned(),
                )
            })?;

        hasher.update(&buffer[..bytes_read]);
    }

    Ok(Fingerprint {
        algorithm: "BLAKE3".to_owned(),
        digest: hasher.finalize().to_hex().to_string(),
        input_bytes: total_bytes,
        domain: domain.to_owned(),
    })
}

fn validate_domain(domain: &str) -> VeritasResult<()> {
    if domain.trim().is_empty() {
        return Err(VeritasError::InvalidInput(
            "Fingerprint domain cannot be empty.".to_owned(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn identical_inputs_produce_identical_fingerprints() {
        let first = fingerprint_bytes(b"veritas", "artifact").unwrap();
        let second = fingerprint_bytes(b"veritas", "artifact").unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn different_inputs_produce_different_fingerprints() {
        let first = fingerprint_bytes(b"model-a", "artifact").unwrap();
        let second = fingerprint_bytes(b"model-b", "artifact").unwrap();

        assert_ne!(first.digest, second.digest);
    }

    #[test]
    fn domains_are_separated() {
        let first = fingerprint_bytes(b"veritas", "dataset").unwrap();
        let second = fingerprint_bytes(b"veritas", "model").unwrap();

        assert_ne!(first.digest, second.digest);
    }

    #[test]
    fn fingerprint_records_input_size() {
        let fingerprint =
            fingerprint_bytes(b"VERITAS", "artifact").unwrap();

        assert_eq!(fingerprint.input_bytes, 7);
    }

    #[test]
    fn streaming_and_in_memory_hashes_match() {
        let data = b"reproducible research artifact";

        let memory = fingerprint_bytes(data, "artifact").unwrap();

        let stream = fingerprint_reader(
            Cursor::new(data),
            "artifact",
        )
        .unwrap();

        assert_eq!(memory, stream);
    }

    #[test]
    fn serialized_values_can_be_fingerprinted() {
        let value = serde_json::json!({
            "experiment": "experiment-001",
            "seed": 42
        });

        let fingerprint =
            fingerprint_serializable(&value, "experiment").unwrap();

        assert_eq!(fingerprint.algorithm, "BLAKE3");
        assert_eq!(fingerprint.digest.len(), 64);
        assert!(fingerprint.validate().is_ok());
    }

    #[test]
    fn empty_domain_is_rejected() {
        assert!(fingerprint_bytes(b"data", " ").is_err());
    }

    #[test]
    fn malformed_fingerprint_is_rejected() {
        let fingerprint = Fingerprint {
            algorithm: "BLAKE3".to_owned(),
            digest: "invalid".to_owned(),
            input_bytes: 10,
            domain: "artifact".to_owned(),
        };

        assert!(fingerprint.validate().is_err());
    }

    #[test]
    fn empty_input_can_be_fingerprinted() {
        let fingerprint = fingerprint_bytes(b"", "artifact").unwrap();

        assert_eq!(fingerprint.input_bytes, 0);
        assert!(fingerprint.validate().is_ok());
    }
}
