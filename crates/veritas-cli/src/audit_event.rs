//! Structured audit events for VERITAS-RS.
//!
//! Event hashes provide tamper evidence only when the serialized event
//! representation is deterministic and the resulting chain is anchored
//! in a trusted location.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// Current audit event schema version.
pub const AUDIT_EVENT_SCHEMA_VERSION: u32 = 1;

/// Maximum number of metadata entries in one event.
pub const MAX_AUDIT_METADATA_ENTRIES: usize = 64;

/// Maximum length of an individual metadata key or value.
pub const MAX_AUDIT_METADATA_FIELD_LENGTH: usize = 1_024;

/// Maximum length of an audit event identifier.
pub const MAX_AUDIT_EVENT_ID_LENGTH: usize = 128;

/// Maximum length of an actor or resource identifier.
pub const MAX_AUDIT_IDENTITY_LENGTH: usize = 256;

/// Classification of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    ArchiveCreated,
    ArchiveImported,
    ArchiveExported,
    ArchiveVerified,
    ArchiveRejected,
    SignatureVerified,
    SignatureRejected,
    PolicyEvaluated,
    ReproducibilityChecked,
    ConfigurationChanged,
    KeyRegistered,
    KeyRevoked,
    UserAuthenticated,
    UserAuthorizationDenied,
    Custom,
}

impl AuditAction {
    /// Stable identifier suitable for machine-readable reports.
    pub const fn identifier(self) -> &'static str {
        match self {
            Self::ArchiveCreated => "archive_created",
            Self::ArchiveImported => "archive_imported",
            Self::ArchiveExported => "archive_exported",
            Self::ArchiveVerified => "archive_verified",
            Self::ArchiveRejected => "archive_rejected",
            Self::SignatureVerified => "signature_verified",
            Self::SignatureRejected => "signature_rejected",
            Self::PolicyEvaluated => "policy_evaluated",
            Self::ReproducibilityChecked => "reproducibility_checked",
            Self::ConfigurationChanged => "configuration_changed",
            Self::KeyRegistered => "key_registered",
            Self::KeyRevoked => "key_revoked",
            Self::UserAuthenticated => "user_authenticated",
            Self::UserAuthorizationDenied => "user_authorization_denied",
            Self::Custom => "custom",
        }
    }
}

/// Outcome of an audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Failure,
    Denied,
    Indeterminate,
}

/// Source category of an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    User,
    Service,
    System,
    External,
}

/// Structured audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub schema_version: u32,
    pub event_id: String,
    pub timestamp_unix: u64,
    pub actor_id: String,
    pub actor_type: AuditActorType,
    pub action: AuditAction,
    pub resource_id: String,
    pub outcome: AuditOutcome,
    pub correlation_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

impl AuditEvent {
    pub const MAX_METADATA_ENTRIES: usize = MAX_AUDIT_METADATA_ENTRIES;
    pub const MAX_CANONICAL_EVENT_BYTES: usize = 128 * 1024;

    /// Constructs and validates a new audit event.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_id: String,
        timestamp_unix: u64,
        actor_id: String,
        actor_type: AuditActorType,
        action: AuditAction,
        resource_id: String,
        outcome: AuditOutcome,
        correlation_id: Option<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, AuditEventError> {
        let event = Self {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            event_id,
            timestamp_unix,
            actor_id,
            actor_type,
            action,
            resource_id,
            outcome,
            correlation_id,
            metadata,
        };

        event.validate()?;
        Ok(event)
    }

    /// Validates all event fields and resource limits.
    pub fn validate(&self) -> Result<(), AuditEventError> {
        if self.schema_version != AUDIT_EVENT_SCHEMA_VERSION {
            return Err(AuditEventError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }

        validate_identifier(
            &self.event_id,
            MAX_AUDIT_EVENT_ID_LENGTH,
            "event identifier",
        )?;

        validate_identifier(
            &self.actor_id,
            MAX_AUDIT_IDENTITY_LENGTH,
            "actor identifier",
        )?;

        validate_identifier(
            &self.resource_id,
            MAX_AUDIT_IDENTITY_LENGTH,
            "resource identifier",
        )?;

        if let Some(correlation_id) = &self.correlation_id {
            validate_identifier(
                correlation_id,
                MAX_AUDIT_EVENT_ID_LENGTH,
                "correlation identifier",
            )?;
        }

        if self.metadata.len() > Self::MAX_METADATA_ENTRIES {
            return Err(AuditEventError::TooManyMetadataEntries);
        }

        for (key, value) in &self.metadata {
            validate_metadata_field(key, "metadata key")?;
            validate_metadata_field(value, "metadata value")?;
        }

        let encoded = serde_json::to_vec(self)
            .map_err(|error| AuditEventError::Serialization(error.to_string()))?;

        if encoded.len() > Self::MAX_CANONICAL_EVENT_BYTES {
            return Err(AuditEventError::EventTooLarge {
                actual: encoded.len(),
                maximum: Self::MAX_CANONICAL_EVENT_BYTES,
            });
        }

        Ok(())
    }

    /// Serializes the event deterministically using ordered metadata keys.
    ///
    /// This method relies on the fixed struct field order and BTreeMap key
    /// ordering. It is a versioned internal encoding, not a general-purpose
    /// canonical JSON standard.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AuditEventError> {
        self.validate()?;

        serde_json::to_vec(self)
            .map_err(|error| AuditEventError::Serialization(error.to_string()))
    }

    /// Computes the event hash with explicit domain separation.
    pub fn event_hash(&self) -> Result<[u8; 32], AuditEventError> {
        let bytes = self.canonical_bytes()?;
        let mut hasher = Sha256::new();

        hasher.update(b"VERITAS-RS-AUDIT-EVENT-V1\0");
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);

        Ok(hasher.finalize().into())
    }

    /// Returns the event hash as lowercase hexadecimal.
    pub fn event_hash_hex(&self) -> Result<String, AuditEventError> {
        let hash = self.event_hash()?;
        Ok(encode_hex(&hash))
    }
}

fn validate_identifier(
    value: &str,
    maximum_length: usize,
    field_name: &'static str,
) -> Result<(), AuditEventError> {
    if value.is_empty()
        || value.len() > maximum_length
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(AuditEventError::InvalidIdentifier(field_name));
    }

    Ok(())
}

fn validate_metadata_field(
    value: &str,
    field_name: &'static str,
) -> Result<(), AuditEventError> {
    if value.is_empty()
        || value.len() > MAX_AUDIT_METADATA_FIELD_LENGTH
        || value.chars().any(|character| character == '\0')
    {
        return Err(AuditEventError::InvalidMetadataField(field_name));
    }

    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut result = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }

    result
}

/// Audit event construction and validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditEventError {
    #[error("unsupported audit event schema version: {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("invalid {0}")]
    InvalidIdentifier(&'static str),

    #[error("invalid {0}")]
    InvalidMetadataField(&'static str),

    #[error("too many audit metadata entries")]
    TooManyMetadataEntries,

    #[error("audit event size {actual} exceeds maximum {maximum}")]
    EventTooLarge {
        actual: usize,
        maximum: usize,
    },

    #[error("audit event serialization failed: {0}")]
    Serialization(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> AuditEvent {
        let mut metadata = BTreeMap::new();
        metadata.insert("archive_format".to_owned(), "v1".to_owned());
        metadata.insert("verification_mode".to_owned(), "strict".to_owned());

        AuditEvent::new(
            "event-001".to_owned(),
            1_765_000_000,
            "researcher-001".to_owned(),
            AuditActorType::User,
            AuditAction::ArchiveVerified,
            "archive-001".to_owned(),
            AuditOutcome::Success,
            Some("correlation-001".to_owned()),
            metadata,
        )
        .unwrap()
    }

    #[test]
    fn valid_event_is_constructed() {
        let event = sample_event();

        assert!(event.validate().is_ok());
        assert_eq!(event.schema_version, AUDIT_EVENT_SCHEMA_VERSION);
        assert_eq!(event.action.identifier(), "archive_verified");
    }

    #[test]
    fn event_hash_is_deterministic() {
        let first = sample_event();
        let second = sample_event();

        assert_eq!(first.event_hash().unwrap(), second.event_hash().unwrap());
        assert_eq!(
            first.event_hash_hex().unwrap(),
            second.event_hash_hex().unwrap()
        );
    }

    #[test]
    fn metadata_changes_event_hash() {
        let first = sample_event();
        let mut second = sample_event();

        second
            .metadata
            .insert("verification_mode".to_owned(), "permissive".to_owned());

        assert_ne!(first.event_hash().unwrap(), second.event_hash().unwrap());
    }

    #[test]
    fn invalid_event_identifier_is_rejected() {
        let mut event = sample_event();
        event.event_id = " invalid ".to_owned();

        assert_eq!(
            event.validate(),
            Err(AuditEventError::InvalidIdentifier(
                "event identifier"
            ))
        );
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let mut event = sample_event();
        event.schema_version = 99;

        assert_eq!(
            event.validate(),
            Err(AuditEventError::UnsupportedSchemaVersion(99))
        );
    }

    #[test]
    fn metadata_entry_limit_is_enforced() {
        let mut event = sample_event();

        for index in 0..=MAX_AUDIT_METADATA_ENTRIES {
            event.metadata.insert(
                format!("key-{index}"),
                "value".to_owned(),
            );
        }

        assert_eq!(
            event.validate(),
            Err(AuditEventError::TooManyMetadataEntries)
        );
    }

    #[test]
    fn event_roundtrips_through_json() {
        let event = sample_event();
        let encoded = serde_json::to_vec(&event).unwrap();
        let decoded: AuditEvent = serde_json::from_slice(&encoded).unwrap();

        assert_eq!(event, decoded);
        assert_eq!(event.event_hash().unwrap(), decoded.event_hash().unwrap());
    }

    #[test]
    fn action_identifiers_are_stable() {
        assert_eq!(AuditAction::ArchiveCreated.identifier(), "archive_created");
        assert_eq!(AuditAction::KeyRevoked.identifier(), "key_revoked");
        assert_eq!(
            AuditAction::UserAuthorizationDenied.identifier(),
            "user_authorization_denied"
        );
    }
}
