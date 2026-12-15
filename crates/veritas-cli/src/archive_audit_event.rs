//! Structured audit events for VERITAS archive operations.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Current audit event schema version.
pub const AUDIT_EVENT_SCHEMA_VERSION: u32 = 1;

/// Actor responsible for an audited operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub actor_id: String,
    pub actor_type: String,
}

/// Classification of an auditable operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    ArchiveCreated,
    ArchiveRead,
    ArchiveUpdated,
    ArchiveDeleted,
    ArchiveVerified,
    ArchiveSigned,
    SignatureVerified,
    KeyRegistered,
    KeyRevoked,
    PolicyEvaluated,
    ProvenanceValidated,
    Custom(String),
}

/// A single immutable audit event.
///
/// Hash fields are populated by the audit-chain layer rather than by
/// this data model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveAuditEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub sequence: u64,
    pub timestamp_unix: u64,
    pub actor: AuditActor,
    pub action: AuditAction,
    pub subject_id: String,
    pub description: String,
    pub metadata: BTreeMap<String, String>,
}

impl ArchiveAuditEvent {
    /// Creates a new event with empty metadata.
    pub fn new(
        event_id: impl Into<String>,
        sequence: u64,
        timestamp_unix: u64,
        actor: AuditActor,
        action: AuditAction,
        subject_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            event_id: event_id.into(),
            sequence,
            timestamp_unix,
            actor,
            action,
            subject_id: subject_id.into(),
            description: description.into(),
            metadata: BTreeMap::new(),
        }
    }

    /// Adds or replaces a metadata entry.
    pub fn with_metadata(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    /// Validates required event fields.
    pub fn validate(&self) -> Result<(), AuditEventError> {
        if self.schema_version != AUDIT_EVENT_SCHEMA_VERSION {
            return Err(AuditEventError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        if self.event_id.trim().is_empty() {
            return Err(AuditEventError::EmptyField("event_id"));
        }

        if self.actor.actor_id.trim().is_empty() {
            return Err(AuditEventError::EmptyField("actor.actor_id"));
        }

        if self.actor.actor_type.trim().is_empty() {
            return Err(AuditEventError::EmptyField("actor.actor_type"));
        }

        if self.subject_id.trim().is_empty() {
            return Err(AuditEventError::EmptyField("subject_id"));
        }

        if self.description.trim().is_empty() {
            return Err(AuditEventError::EmptyField("description"));
        }

        for key in self.metadata.keys() {
            if key.trim().is_empty() {
                return Err(AuditEventError::EmptyMetadataKey);
            }
        }

        Ok(())
    }
}

/// Validation errors for audit events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEventError {
    UnsupportedSchemaVersion(u32),
    EmptyField(&'static str),
    EmptyMetadataKey,
}

impl fmt::Display for AuditEventError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(version) => {
                write!(formatter, "unsupported audit schema version: {version}")
            }
            Self::EmptyField(field) => {
                write!(formatter, "audit event field is empty: {field}")
            }
            Self::EmptyMetadataKey => {
                write!(formatter, "audit metadata contains an empty key")
            }
        }
    }
}

impl std::error::Error for AuditEventError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> ArchiveAuditEvent {
        ArchiveAuditEvent::new(
            "event-001",
            1,
            1_800_000_000,
            AuditActor {
                actor_id: "researcher-001".to_string(),
                actor_type: "user".to_string(),
            },
            AuditAction::ArchiveCreated,
            "archive-001",
            "Created a research archive",
        )
    }

    #[test]
    fn creates_valid_event() {
        let event = sample_event();

        assert_eq!(event.schema_version, AUDIT_EVENT_SCHEMA_VERSION);
        assert_eq!(event.sequence, 1);
        assert!(event.validate().is_ok());
    }

    #[test]
    fn supports_metadata() {
        let event = sample_event()
            .with_metadata("source", "cli")
            .with_metadata("environment", "test");

        assert_eq!(
            event.metadata.get("source"),
            Some(&"cli".to_string())
        );
        assert!(event.validate().is_ok());
    }

    #[test]
    fn rejects_empty_event_id() {
        let mut event = sample_event();
        event.event_id.clear();

        assert_eq!(
            event.validate(),
            Err(AuditEventError::EmptyField("event_id"))
        );
    }

    #[test]
    fn rejects_empty_actor_id() {
        let mut event = sample_event();
        event.actor.actor_id.clear();

        assert_eq!(
            event.validate(),
            Err(AuditEventError::EmptyField("actor.actor_id"))
        );
    }

    #[test]
    fn rejects_empty_subject_id() {
        let mut event = sample_event();
        event.subject_id.clear();

        assert_eq!(
            event.validate(),
            Err(AuditEventError::EmptyField("subject_id"))
        );
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut event = sample_event();
        event.schema_version = 99;

        assert_eq!(
            event.validate(),
            Err(AuditEventError::UnsupportedSchemaVersion(99))
        );
    }

    #[test]
    fn rejects_empty_metadata_key() {
        let mut event = sample_event();
        event.metadata.insert(String::new(), "value".to_string());

        assert_eq!(
            event.validate(),
            Err(AuditEventError::EmptyMetadataKey)
        );
    }

    #[test]
    fn serializes_and_deserializes_event() {
        let event = sample_event()
            .with_metadata("operation", "archive-create");

        let serialized = serde_json::to_string(&event).unwrap();
        let restored: ArchiveAuditEvent =
            serde_json::from_str(&serialized).unwrap();

        assert_eq!(event, restored);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn supports_custom_actions() {
        let event = ArchiveAuditEvent::new(
            "event-custom",
            2,
            1_800_000_001,
            AuditActor {
                actor_id: "system".to_string(),
                actor_type: "service".to_string(),
            },
            AuditAction::Custom("model_exported".to_string()),
            "model-001",
            "Exported a trained model",
        );

        assert!(event.validate().is_ok());
    }
}
