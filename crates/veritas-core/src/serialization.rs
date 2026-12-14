
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{VeritasError, VeritasResult};

/// Current serialization envelope version.
pub const SERIALIZATION_VERSION: u32 = 1;

/// Versioned envelope for a serialized VERITAS-RS document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocumentEnvelope<T> {
    /// Serialization format version.
    pub format_version: u32,

    /// Document type identifier.
    pub document_type: String,

    /// Document payload.
    pub payload: T,
}

impl<T> DocumentEnvelope<T> {
    /// Creates a versioned document envelope.
    ///
    /// # Errors
    ///
    /// Returns an error when the document type is empty.
    pub fn new(
        document_type: impl Into<String>,
        payload: T,
    ) -> VeritasResult<Self> {
        let document_type = document_type.into();

        if document_type.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Document type cannot be empty.".to_owned(),
            ));
        }

        Ok(Self {
            format_version: SERIALIZATION_VERSION,
            document_type,
            payload,
        })
    }

    /// Validates envelope metadata.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.format_version != SERIALIZATION_VERSION {
            return Err(VeritasError::InvalidInput(
                "Unsupported serialization format version.".to_owned(),
            ));
        }

        if self.document_type.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Document type cannot be empty.".to_owned(),
            ));
        }

        Ok(())
    }
}

/// Serializes a value into pretty-printed JSON.
pub fn to_json<T: Serialize>(value: &T) -> VeritasResult<String> {
    Ok(serde_json::to_string_pretty(value)?)
}

/// Deserializes a JSON string into a typed value.
pub fn from_json<T: DeserializeOwned>(json: &str) -> VeritasResult<T> {
    Ok(serde_json::from_str(json)?)
}

/// Serializes a value into a versioned JSON envelope.
pub fn to_versioned_json<T: Serialize>(
    document_type: &str,
    payload: &T,
) -> VeritasResult<String> {
    let envelope = DocumentEnvelope::new(
        document_type,
        payload,
    )?;

    to_json(&envelope)
}

/// Deserializes and validates a versioned JSON envelope.
pub fn from_versioned_json<T: DeserializeOwned>(
    json: &str,
    expected_document_type: &str,
) -> VeritasResult<DocumentEnvelope<T>> {
    if expected_document_type.trim().is_empty() {
        return Err(VeritasError::InvalidInput(
            "Expected document type cannot be empty.".to_owned(),
        ));
    }

    let envelope: DocumentEnvelope<T> = from_json(json)?;

    envelope.validate()?;

    if envelope.document_type != expected_document_type {
        return Err(VeritasError::InvalidInput(
            "Unexpected document type.".to_owned(),
        ));
    }

    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct TestPayload {
        experiment_id: String,
        seed: u64,
    }

    fn sample_payload() -> TestPayload {
        TestPayload {
            experiment_id: "experiment-001".to_owned(),
            seed: 42,
        }
    }

    #[test]
    fn serializes_and_deserializes_json() {
        let payload = sample_payload();

        let json = to_json(&payload).unwrap();
        let restored: TestPayload = from_json(&json).unwrap();

        assert_eq!(payload, restored);
    }

    #[test]
    fn creates_versioned_envelope() {
        let envelope =
            DocumentEnvelope::new("experiment", sample_payload()).unwrap();

        assert_eq!(
            envelope.format_version,
            SERIALIZATION_VERSION
        );

        assert!(envelope.validate().is_ok());
    }

    #[test]
    fn rejects_empty_document_type() {
        assert!(
            DocumentEnvelope::new(" ", sample_payload()).is_err()
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut envelope =
            DocumentEnvelope::new("experiment", sample_payload()).unwrap();

        envelope.format_version = 999;

        assert!(envelope.validate().is_err());
    }

    #[test]
    fn versioned_document_round_trips() {
        let payload = sample_payload();

        let json =
            to_versioned_json("experiment", &payload).unwrap();

        let restored: DocumentEnvelope<TestPayload> =
            from_versioned_json(&json, "experiment").unwrap();

        assert_eq!(restored.payload, payload);
    }

    #[test]
    fn rejects_wrong_document_type() {
        let json =
            to_versioned_json("experiment", &sample_payload()).unwrap();

        let result: VeritasResult<DocumentEnvelope<TestPayload>> =
            from_versioned_json(&json, "verification-report");

        assert!(result.is_err());
    }

    #[test]
    fn rejects_invalid_json() {
        let result: VeritasResult<TestPayload> =
            from_json("{ invalid json }");

        assert!(result.is_err());
    }
}
