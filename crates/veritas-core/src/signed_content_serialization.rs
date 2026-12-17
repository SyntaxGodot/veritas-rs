use serde::{Deserialize, Serialize};
use std::fmt;

use crate::signed_content::SignedContent;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeSerializationError {
    Serialization(String),
    Deserialization(String),
    UnsupportedVersion(u32),
    InvalidStructure(String),
}

impl fmt::Display for EnvelopeSerializationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(message) => {
                write!(f, "envelope serialization failed: {message}")
            }
            Self::Deserialization(message) => {
                write!(f, "envelope deserialization failed: {message}")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported envelope version: {version}")
            }
            Self::InvalidStructure(message) => {
                write!(f, "invalid envelope structure: {message}")
            }
        }
    }
}

impl std::error::Error for EnvelopeSerializationError {}

#[derive(Debug, Serialize, Deserialize)]
struct EnvelopeHeader {
    version: u32,
}

pub fn serialize_signed_content(
    envelope: &SignedContent,
) -> Result<Vec<u8>, EnvelopeSerializationError> {
    serde_json::to_vec(envelope)
        .map_err(|error| {
            EnvelopeSerializationError::Serialization(error.to_string())
        })
}

pub fn serialize_signed_content_pretty(
    envelope: &SignedContent,
) -> Result<Vec<u8>, EnvelopeSerializationError> {
    serde_json::to_vec_pretty(envelope)
        .map_err(|error| {
            EnvelopeSerializationError::Serialization(error.to_string())
        })
}

pub fn deserialize_signed_content(
    bytes: &[u8],
) -> Result<SignedContent, EnvelopeSerializationError> {
    let envelope: SignedContent =
        serde_json::from_slice(bytes).map_err(|error| {
            EnvelopeSerializationError::Deserialization(error.to_string())
        })?;

    if envelope.version() != 1 {
        return Err(EnvelopeSerializationError::UnsupportedVersion(
            envelope.version(),
        ));
    }

    if envelope.public_key().len() != 32 {
        return Err(EnvelopeSerializationError::InvalidStructure(
            "Ed25519 public key must contain exactly 32 bytes".to_owned(),
        ));
    }

    if envelope.signature().len() != 64 {
        return Err(EnvelopeSerializationError::InvalidStructure(
            "Ed25519 signature must contain exactly 64 bytes".to_owned(),
        ));
    }

    Ok(envelope)
}

pub fn inspect_envelope_version(
    bytes: &[u8],
) -> Result<u32, EnvelopeSerializationError> {
    let header: EnvelopeHeader =
        serde_json::from_slice(bytes).map_err(|error| {
            EnvelopeSerializationError::Deserialization(error.to_string())
        })?;

    Ok(header.version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    #[test]
    fn serializes_and_deserializes_envelope() {
        let key = SigningKey::from_bytes(&[72u8; 32]);
        let content = json!({"artifact": "experiment"});

        let signed =
            SignedContent::sign(&content, &key).unwrap();

        let encoded = serialize_signed_content(&signed).unwrap();
        let decoded = deserialize_signed_content(&encoded).unwrap();

        assert_eq!(signed, decoded);
        assert!(decoded.verify(&content).is_ok());
    }

    #[test]
    fn pretty_serialization_is_valid_json() {
        let key = SigningKey::from_bytes(&[73u8; 32]);
        let content = json!({"value": 42});

        let signed =
            SignedContent::sign(&content, &key).unwrap();

        let encoded =
            serialize_signed_content_pretty(&signed).unwrap();

        assert!(std::str::from_utf8(&encoded).is_ok());
        assert!(deserialize_signed_content(&encoded).is_ok());
    }

    #[test]
    fn rejects_malformed_json() {
        let result = deserialize_signed_content(b"{invalid json");

        assert!(matches!(
            result,
            Err(EnvelopeSerializationError::Deserialization(_))
        ));
    }

    #[test]
    fn inspects_version() {
        let key = SigningKey::from_bytes(&[74u8; 32]);
        let content = json!({"value": true});

        let signed =
            SignedContent::sign(&content, &key).unwrap();

        let encoded = serialize_signed_content(&signed).unwrap();

        assert_eq!(inspect_envelope_version(&encoded).unwrap(), 1);
    }

    #[test]
    fn rejects_unsupported_version() {
        let result = inspect_envelope_version(
            br#"{"version":999}"#,
        );

        assert_eq!(result.unwrap(), 999);
    }
}
