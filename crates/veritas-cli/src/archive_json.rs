use crate::archive_output::ArchiveOutput;
use serde::de::DeserializeOwned;
use std::fmt;

/// Errors produced by archive JSON operations.
#[derive(Debug)]
pub enum ArchiveJsonError {
    Serialization(serde_json::Error),
    Deserialization(serde_json::Error),
}

impl fmt::Display for ArchiveJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Serialization(error) => {
                write!(f, "archive JSON serialization failed: {error}")
            }
            Self::Deserialization(error) => {
                write!(f, "archive JSON deserialization failed: {error}")
            }
        }
    }
}

impl std::error::Error for ArchiveJsonError {}

/// Serialize an archive audit result into compact JSON.
pub fn to_json(output: &ArchiveOutput) -> Result<String, ArchiveJsonError> {
    serde_json::to_string(output)
        .map_err(ArchiveJsonError::Serialization)
}

/// Serialize an archive audit result into formatted JSON.
pub fn to_pretty_json(
    output: &ArchiveOutput,
) -> Result<String, ArchiveJsonError> {
    serde_json::to_string_pretty(output)
        .map_err(ArchiveJsonError::Serialization)
}

/// Deserialize an archive audit result from JSON.
pub fn from_json(input: &str) -> Result<ArchiveOutput, ArchiveJsonError> {
    serde_json::from_str(input)
        .map_err(ArchiveJsonError::Deserialization)
}

/// Deserialize any JSON value into a requested type.
///
/// This helper is useful for future versioned archive metadata.
pub fn decode_json<T: DeserializeOwned>(
    input: &str,
) -> Result<T, ArchiveJsonError> {
    serde_json::from_str(input)
        .map_err(ArchiveJsonError::Deserialization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveFinding, ArchiveStatus, ArchiveSummary, FindingSeverity,
    };

    fn sample_output() -> ArchiveOutput {
        ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::PassedWithWarnings,
            ArchiveSummary {
                records_discovered: 5,
                records_valid: 5,
                records_invalid: 0,
                generations_discovered: 5,
                generation_gaps: 1,
            },
            vec![
                ArchiveFinding::new(
                    "GENERATION_GAP",
                    FindingSeverity::Warning,
                    "A generation is missing",
                )
                .for_generation(3),
            ],
        )
    }

    #[test]
    fn compact_json_round_trip() {
        let original = sample_output();

        let encoded = to_json(&original).expect("encode JSON");
        let decoded = from_json(&encoded).expect("decode JSON");

        assert_eq!(decoded, original);
    }

    #[test]
    fn pretty_json_contains_indentation() {
        let encoded =
            to_pretty_json(&sample_output()).expect("encode pretty JSON");

        assert!(encoded.contains('\n'));
        assert!(encoded.contains("  \"schema_version\""));
    }

    #[test]
    fn invalid_json_returns_deserialization_error() {
        let result = from_json("{ invalid json }");

        assert!(matches!(
            result,
            Err(ArchiveJsonError::Deserialization(_))
        ));
    }

    #[test]
    fn serialization_preserves_finding_information() {
        let encoded = to_json(&sample_output()).expect("encode JSON");

        assert!(encoded.contains("GENERATION_GAP"));
        assert!(encoded.contains("A generation is missing"));
        assert!(encoded.contains("\"generation\":3"));
    }

    #[test]
    fn generic_decoder_supports_metadata_values() {
        let decoded: serde_json::Value =
            decode_json(r#"{"version":"1.0","verified":true}"#)
                .expect("decode JSON value");

        assert_eq!(decoded["version"], "1.0");
        assert_eq!(decoded["verified"], true);
    }
}
