use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit::{AnchorPolicyAuditEvent, AnchorPolicyAuditOutcome};

pub const AUDIT_EXPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditExport {
    version: u32,
    exported_at_unix_ms: u64,
    events: Vec<AnchorPolicyAuditExportEvent>,
    integrity_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditExportEvent {
    sequence: u64,
    policy_name: String,
    policy_revision: u64,
    outcome: AnchorPolicyAuditOutcome,
    rejection: Option<String>,
    warnings: Vec<String>,
    recorded_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorPolicyAuditExportError {
    #[error("unsupported audit export version: {0}")]
    UnsupportedVersion(u32),

    #[error("audit export contains no events")]
    EmptyExport,

    #[error("audit export event sequence is invalid")]
    InvalidSequence,

    #[error("audit export contains an invalid event: {0}")]
    InvalidEvent(String),

    #[error("audit export integrity hash does not match")]
    IntegrityMismatch,

    #[error("audit export serialization failed: {0}")]
    Serialization(String),

    #[error("audit export deserialization failed: {0}")]
    Deserialization(String),
}

impl AnchorPolicyAuditExportEvent {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn policy_name(&self) -> &str {
        &self.policy_name
    }

    pub fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    pub fn outcome(&self) -> &AnchorPolicyAuditOutcome {
        &self.outcome
    }

    pub fn rejection(&self) -> Option<&str> {
        self.rejection.as_deref()
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn recorded_at_unix_ms(&self) -> u64 {
        self.recorded_at_unix_ms
    }

    fn validate(&self) -> Result<(), AnchorPolicyAuditExportError> {
        if self.sequence == 0 {
            return Err(AnchorPolicyAuditExportError::InvalidSequence);
        }

        if self.policy_name.trim().is_empty() {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "policy name must not be empty".to_owned(),
            ));
        }

        if self.policy_revision == 0 {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "policy revision must be greater than zero".to_owned(),
            ));
        }

        if self.warnings.iter().any(|warning| warning.trim().is_empty()) {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "warning entries must not be empty".to_owned(),
            ));
        }

        if self.rejection.as_ref().is_some_and(|reason| reason.trim().is_empty()) {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "rejection reason must not be empty".to_owned(),
            ));
        }

        if matches!(self.outcome, AnchorPolicyAuditOutcome::Rejected)
            && self.rejection.is_none()
        {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "rejected events require a rejection reason".to_owned(),
            ));
        }

        if !matches!(self.outcome, AnchorPolicyAuditOutcome::Rejected)
            && self.rejection.is_some()
        {
            return Err(AnchorPolicyAuditExportError::InvalidEvent(
                "accepted events cannot contain a rejection reason".to_owned(),
            ));
        }

        Ok(())
    }
}

impl AnchorPolicyAuditExport {
    pub fn from_events(
        events: &[AnchorPolicyAuditEvent],
        exported_at_unix_ms: u64,
    ) -> Result<Self, AnchorPolicyAuditExportError> {
        if events.is_empty() {
            return Err(AnchorPolicyAuditExportError::EmptyExport);
        }

        let mut exported_events = Vec::with_capacity(events.len());

        for event in events {
            event
                .validate()
                .map_err(|error| {
                    AnchorPolicyAuditExportError::InvalidEvent(error.to_string())
                })?;

            exported_events.push(AnchorPolicyAuditExportEvent {
                sequence: event.sequence(),
                policy_name: event.policy_name().to_owned(),
                policy_revision: event.policy_revision(),
                outcome: event.outcome().clone(),
                rejection: event.rejection().map(str::to_owned),
                warnings: event.warnings().to_vec(),
                recorded_at_unix_ms: event.recorded_at_unix_ms(),
            });
        }

        let export = Self {
            version: AUDIT_EXPORT_VERSION,
            exported_at_unix_ms,
            events: exported_events,
            integrity_hash: String::new(),
        };

        let integrity_hash = export.calculate_integrity_hash()?;

        let export = Self {
            integrity_hash,
            ..export
        };

        export.validate()?;

        Ok(export)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn exported_at_unix_ms(&self) -> u64 {
        self.exported_at_unix_ms
    }

    pub fn events(&self) -> &[AnchorPolicyAuditExportEvent] {
        &self.events
    }

    pub fn integrity_hash(&self) -> &str {
        &self.integrity_hash
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditExportError> {
        if self.version != AUDIT_EXPORT_VERSION {
            return Err(
                AnchorPolicyAuditExportError::UnsupportedVersion(self.version),
            );
        }

        if self.events.is_empty() {
            return Err(AnchorPolicyAuditExportError::EmptyExport);
        }

        for (index, event) in self.events.iter().enumerate() {
            event.validate()?;

            let expected_sequence = (index as u64)
                .checked_add(1)
                .ok_or(AnchorPolicyAuditExportError::InvalidSequence)?;

            if event.sequence != expected_sequence {
                return Err(AnchorPolicyAuditExportError::InvalidSequence);
            }
        }

        let expected_hash = self.calculate_integrity_hash()?;

        if self.integrity_hash != expected_hash {
            return Err(AnchorPolicyAuditExportError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(&self) -> Result<String, AnchorPolicyAuditExportError> {
        self.validate()?;

        serde_json::to_string_pretty(self)
            .map_err(|error| {
                AnchorPolicyAuditExportError::Serialization(error.to_string())
            })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, AnchorPolicyAuditExportError> {
        let export: Self = serde_json::from_str(json)
            .map_err(|error| {
                AnchorPolicyAuditExportError::Deserialization(error.to_string())
            })?;

        export.validate()?;

        Ok(export)
    }

    fn calculate_integrity_hash(
        &self,
    ) -> Result<String, AnchorPolicyAuditExportError> {
        let canonical_payload = serde_json::to_vec(&(
            self.version,
            self.exported_at_unix_ms,
            &self.events,
        ))
        .map_err(|error| {
            AnchorPolicyAuditExportError::Serialization(error.to_string())
        })?;

        Ok(blake3::hash(&canonical_payload).to_hex().to_string())
    }
}
