use crate::archive_cli_errors::{
    ArchiveCliError,
    ArchiveCliErrorCode,
    ArchiveCliErrorKind,
};
use crate::archive_cli_schema::{
    validate_output_schema,
    CURRENT_SCHEMA_VERSION,
};
use crate::archive_output::ArchiveOutput;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Immutable snapshot of an archive audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSnapshot {
    pub snapshot_id: String,
    pub schema_version: String,
    pub created_at_unix_seconds: u64,
    pub output: ArchiveOutput,
}

impl ArchiveSnapshot {
    /// Create a snapshot using the current system clock.
    pub fn capture(
        snapshot_id: impl Into<String>,
        output: ArchiveOutput,
    ) -> Result<Self, ArchiveCliError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| {
                ArchiveCliError::new(
                    ArchiveCliErrorCode::InternalError,
                    ArchiveCliErrorKind::Internal,
                    error.to_string(),
                )
            })?
            .as_secs();

        Self::capture_at(snapshot_id, timestamp, output)
    }

    /// Create a snapshot with an explicit timestamp.
    ///
    /// This constructor supports deterministic tests and reproducible
    /// snapshot creation in controlled environments.
    pub fn capture_at(
        snapshot_id: impl Into<String>,
        timestamp: u64,
        output: ArchiveOutput,
    ) -> Result<Self, ArchiveCliError> {
        let snapshot_id = snapshot_id.into();

        if snapshot_id.trim().is_empty() {
            return Err(ArchiveCliError::invalid_arguments(
                "Snapshot identifier cannot be empty",
            ));
        }

        validate_output_schema(&output)?;

        Ok(Self {
            snapshot_id,
            schema_version: CURRENT_SCHEMA_VERSION.to_owned(),
            created_at_unix_seconds: timestamp,
            output,
        })
    }

    /// Validate the snapshot structure and embedded output schema.
    pub fn validate(&self) -> Result<(), ArchiveCliError> {
        if self.snapshot_id.trim().is_empty() {
            return Err(ArchiveCliError::invalid_arguments(
                "Snapshot identifier cannot be empty",
            ));
        }

        if self.schema_version != CURRENT_SCHEMA_VERSION {
            return Err(ArchiveCliError::new(
                ArchiveCliErrorCode::InvalidConfiguration,
                ArchiveCliErrorKind::Configuration,
                "Unsupported snapshot schema version",
            ));
        }

        validate_output_schema(&self.output)
    }

    /// Serialize the complete snapshot to JSON.
    pub fn to_json(&self) -> Result<String, ArchiveCliError> {
        serde_json::to_string_pretty(self).map_err(|error| {
            ArchiveCliError::new(
                ArchiveCliErrorCode::SerializationFailed,
                ArchiveCliErrorKind::Serialization,
                error.to_string(),
            )
        })
    }

    /// Deserialize a snapshot and validate it.
    pub fn from_json(input: &str) -> Result<Self, ArchiveCliError> {
        let snapshot: Self = serde_json::from_str(input).map_err(|error| {
            ArchiveCliError::new(
                ArchiveCliErrorCode::SerializationFailed,
                ArchiveCliErrorKind::Serialization,
                error.to_string(),
            )
        })?;

        snapshot.validate()?;

        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_output::{
        ArchiveStatus,
        ArchiveSummary,
    };

    fn sample_output() -> ArchiveOutput {
        ArchiveOutput::new(
            "archive_audit",
            ArchiveStatus::Passed,
            ArchiveSummary {
                records_discovered: 12,
                records_valid: 12,
                records_invalid: 0,
                generations_discovered: 12,
                generation_gaps: 0,
            },
            Vec::new(),
        )
    }

    #[test]
    fn captures_snapshot_at_explicit_time() {
        let snapshot = ArchiveSnapshot::capture_at(
            "snapshot-001",
            1_700_000_000,
            sample_output(),
        )
        .unwrap();

        assert_eq!(snapshot.snapshot_id, "snapshot-001");
        assert_eq!(snapshot.created_at_unix_seconds, 1_700_000_000);
        assert_eq!(snapshot.schema_version, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn rejects_empty_identifier() {
        let result = ArchiveSnapshot::capture_at(
            " ",
            1_700_000_000,
            sample_output(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn validates_snapshot() {
        let snapshot = ArchiveSnapshot::capture_at(
            "snapshot-002",
            1_700_000_000,
            sample_output(),
        )
        .unwrap();

        assert!(snapshot.validate().is_ok());
    }

    #[test]
    fn serializes_and_deserializes_snapshot() {
        let original = ArchiveSnapshot::capture_at(
            "snapshot-003",
            1_700_000_000,
            sample_output(),
        )
        .unwrap();

        let json = original.to_json().unwrap();
        let restored = ArchiveSnapshot::from_json(&json).unwrap();

        assert_eq!(original, restored);
    }

    #[test]
    fn rejects_invalid_snapshot_json() {
        let result = ArchiveSnapshot::from_json("{invalid}");

        assert!(result.is_err());
    }

    #[test]
    fn rejects_unsupported_snapshot_version() {
        let mut snapshot = ArchiveSnapshot::capture_at(
            "snapshot-004",
            1_700_000_000,
            sample_output(),
        )
        .unwrap();

        snapshot.schema_version = "2.0.0".to_owned();

        assert!(snapshot.validate().is_err());
    }

    #[test]
    fn capture_uses_system_clock() {
        let snapshot = ArchiveSnapshot::capture(
            "snapshot-clock",
            sample_output(),
        )
        .unwrap();

        assert!(snapshot.created_at_unix_seconds > 0);
    }
}
