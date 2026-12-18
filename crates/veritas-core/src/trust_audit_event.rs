use serde::{Deserialize, Serialize};

use crate::key_fingerprint::KeyFingerprint;
use crate::trust_decision::OverallDecision;
use crate::trust_policy::TrustRejectionReason;
use crate::trusted_signer_registry::TrustLevel;

pub const TRUST_AUDIT_EVENT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustAuditAction {
    SignerRegistered,
    SignerRevoked,
    SignerRestored,
    SignerRemoved,
    TrustEvaluated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustAuditOutcome {
    Success,
    Rejected,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustAuditDetail {
    RegistryChanged {
        previous_level: Option<TrustLevel>,
        resulting_level: Option<TrustLevel>,
    },
    Evaluation {
        decision: OverallDecision,
        rejection_reason: Option<TrustRejectionReason>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAuditEvent {
    version: u32,
    event_id: String,
    timestamp_unix_ms: u64,
    action: TrustAuditAction,
    outcome: TrustAuditOutcome,
    fingerprint: KeyFingerprint,
    detail: TrustAuditDetail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAuditError {
    EmptyEventId,
    UnsupportedVersion(u32),
}

impl std::fmt::Display for TrustAuditError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyEventId => write!(formatter, "audit event ID cannot be empty"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported audit event version: {version}")
            }
        }
    }
}

impl std::error::Error for TrustAuditError {}

impl TrustAuditEvent {
    pub fn new(
        event_id: impl Into<String>,
        timestamp_unix_ms: u64,
        action: TrustAuditAction,
        outcome: TrustAuditOutcome,
        fingerprint: KeyFingerprint,
        detail: TrustAuditDetail,
    ) -> Result<Self, TrustAuditError> {
        let event_id = event_id.into();

        if event_id.trim().is_empty() {
            return Err(TrustAuditError::EmptyEventId);
        }

        Ok(Self {
            version: TRUST_AUDIT_EVENT_VERSION,
            event_id,
            timestamp_unix_ms,
            action,
            outcome,
            fingerprint,
            detail,
        })
    }

    pub fn validate(&self) -> Result<(), TrustAuditError> {
        if self.version != TRUST_AUDIT_EVENT_VERSION {
            return Err(TrustAuditError::UnsupportedVersion(self.version));
        }

        if self.event_id.trim().is_empty() {
            return Err(TrustAuditError::EmptyEventId);
        }

        Ok(())
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn timestamp_unix_ms(&self) -> u64 {
        self.timestamp_unix_ms
    }

    pub fn action(&self) -> &TrustAuditAction {
        &self.action
    }

    pub fn outcome(&self) -> &TrustAuditOutcome {
        &self.outcome
    }

    pub fn fingerprint(&self) -> &KeyFingerprint {
        &self.fingerprint
    }

    pub fn detail(&self) -> &TrustAuditDetail {
        &self.detail
    }
}

impl TrustAuditDetail {
    pub fn registry_change(
        previous_level: Option<TrustLevel>,
        resulting_level: Option<TrustLevel>,
    ) -> Self {
        Self::RegistryChanged {
            previous_level,
            resulting_level,
        }
    }

    pub fn evaluation(
        decision: OverallDecision,
        rejection_reason: Option<TrustRejectionReason>,
    ) -> Self {
        Self::Evaluation {
            decision,
            rejection_reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_fingerprint::{
        fingerprint_public_key,
        KeyAlgorithm,
    };

    fn fingerprint() -> KeyFingerprint {
        fingerprint_public_key(KeyAlgorithm::Ed25519, &[9; 32])
            .expect("fingerprint creation should succeed")
    }

    fn sample_event() -> TrustAuditEvent {
        TrustAuditEvent::new(
            "event-001",
            1_800_000_000_000,
            TrustAuditAction::SignerRegistered,
            TrustAuditOutcome::Success,
            fingerprint(),
            TrustAuditDetail::registry_change(
                None,
                Some(TrustLevel::Trusted),
            ),
        )
        .expect("event should be valid")
    }

    #[test]
    fn creates_versioned_event() {
        let event = sample_event();

        assert_eq!(event.version(), TRUST_AUDIT_EVENT_VERSION);
        assert_eq!(event.event_id(), "event-001");
        assert_eq!(
            event.action(),
            &TrustAuditAction::SignerRegistered
        );
    }

    #[test]
    fn rejects_empty_event_id() {
        let result = TrustAuditEvent::new(
            "   ",
            100,
            TrustAuditAction::SignerRegistered,
            TrustAuditOutcome::Success,
            fingerprint(),
            TrustAuditDetail::registry_change(
                None,
                Some(TrustLevel::Trusted),
            ),
        );

        assert_eq!(result, Err(TrustAuditError::EmptyEventId));
    }

    #[test]
    fn validates_supported_version() {
        assert!(sample_event().validate().is_ok());
    }

    #[test]
    fn serializes_and_deserializes_event() {
        let event = sample_event();

        let serialized =
            serde_json::to_string(&event).expect("serialization should succeed");

        let restored: TrustAuditEvent =
            serde_json::from_str(&serialized)
                .expect("deserialization should succeed");

        assert_eq!(restored, event);
        assert!(restored.validate().is_ok());
    }

    #[test]
    fn preserves_evaluation_details() {
        let detail = TrustAuditDetail::evaluation(
            OverallDecision::Rejected,
            Some(TrustRejectionReason::RevokedSigner),
        );

        assert_eq!(
            detail,
            TrustAuditDetail::Evaluation {
                decision: OverallDecision::Rejected,
                rejection_reason: Some(
                    TrustRejectionReason::RevokedSigner
                ),
            }
        );
    }

    #[test]
    fn preserves_registry_transition() {
        let detail = TrustAuditDetail::registry_change(
            Some(TrustLevel::Trusted),
            Some(TrustLevel::Revoked),
        );

        assert_eq!(
            detail,
            TrustAuditDetail::RegistryChanged {
                previous_level: Some(TrustLevel::Trusted),
                resulting_level: Some(TrustLevel::Revoked),
            }
        );
    }

    #[test]
    fn rejects_unsupported_serialized_version() {
        let mut value = serde_json::to_value(sample_event())
            .expect("serialization should succeed");

        value["version"] = serde_json::json!(999);

        let restored: TrustAuditEvent =
            serde_json::from_value(value)
                .expect("event structure should deserialize");

        assert_eq!(
            restored.validate(),
            Err(TrustAuditError::UnsupportedVersion(999))
        );
    }
}
