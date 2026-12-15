//! Dedicated validation layer for VERITAS-RS audit events.

use crate::audit_event::{
    AuditAction, AuditEvent, AuditEventError, AuditOutcome,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum tolerated clock skew into the future.
pub const DEFAULT_MAXIMUM_FUTURE_SKEW_SECONDS: u64 = 300;

/// Severity of an audit validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditValidationSeverity {
    Warning,
    Error,
}

/// Machine-readable audit validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditValidationFinding {
    pub code: String,
    pub severity: AuditValidationSeverity,
    pub message: String,
}

/// Result of validating one audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventValidationReport {
    pub valid: bool,
    pub event_id: String,
    pub checked_at_unix: u64,
    pub findings: Vec<AuditValidationFinding>,
}

impl AuditEventValidationReport {
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == AuditValidationSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == AuditValidationSeverity::Warning)
            .count()
    }
}

/// Configuration for audit event validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEventValidationPolicy {
    pub maximum_future_skew_seconds: u64,
    pub reject_zero_timestamp: bool,
    pub reject_custom_actions: bool,
    pub require_correlation_id: bool,
}

impl Default for AuditEventValidationPolicy {
    fn default() -> Self {
        Self {
            maximum_future_skew_seconds: DEFAULT_MAXIMUM_FUTURE_SKEW_SECONDS,
            reject_zero_timestamp: true,
            reject_custom_actions: false,
            require_correlation_id: false,
        }
    }
}

/// Validates audit events against structural and operational rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEventValidator {
    policy: AuditEventValidationPolicy,
}

impl Default for AuditEventValidator {
    fn default() -> Self {
        Self::new(AuditEventValidationPolicy::default())
    }
}

impl AuditEventValidator {
    pub fn new(
        policy: AuditEventValidationPolicy,
    ) -> Self {
        Self { policy }
    }

    pub fn policy(&self) -> AuditEventValidationPolicy {
        self.policy
    }

    /// Validates an event against a supplied reference timestamp.
    ///
    /// The reference timestamp is supplied by the caller to keep validation
    /// deterministic and avoid embedding system-clock access in this module.
    pub fn validate(
        &self,
        event: &AuditEvent,
        checked_at_unix: u64,
    ) -> AuditEventValidationReport {
        let mut findings = Vec::new();

        if let Err(error) = event.validate() {
            findings.push(error_finding("invalid_event", error.to_string()));
        }

        if self.policy.reject_zero_timestamp && event.timestamp_unix == 0 {
            findings.push(error_finding(
                "zero_timestamp",
                "Audit event timestamp must be greater than zero.",
            ));
        }

        let latest_allowed = checked_at_unix
            .saturating_add(self.policy.maximum_future_skew_seconds);

        if event.timestamp_unix > latest_allowed {
            findings.push(error_finding(
                "future_timestamp",
                "Audit event timestamp exceeds the permitted future clock skew.",
            ));
        }

        if self.policy.require_correlation_id
            && event.correlation_id.as_deref().unwrap_or("").is_empty()
        {
            findings.push(error_finding(
                "missing_correlation_id",
                "A correlation identifier is required by the validation policy.",
            ));
        }

        if self.policy.reject_custom_actions
            && event.action == AuditAction::Custom
        {
            findings.push(error_finding(
                "custom_action_forbidden",
                "Custom audit actions are not permitted by this policy.",
            ));
        }

        if event.action == AuditAction::UserAuthorizationDenied
            && event.outcome != AuditOutcome::Denied
        {
            findings.push(error_finding(
                "authorization_outcome_mismatch",
                "User authorization denial events must use the denied outcome.",
            ));
        }

        if event.action == AuditAction::SignatureRejected
            && event.outcome == AuditOutcome::Success
        {
            findings.push(error_finding(
                "signature_outcome_mismatch",
                "Signature rejection events cannot have a successful outcome.",
            ));
        }

        if event.action == AuditAction::SignatureVerified
            && event.outcome == AuditOutcome::Denied
        {
            findings.push(error_finding(
                "signature_outcome_mismatch",
                "Signature verification events cannot have a denied outcome.",
            ));
        }

        let valid = !findings
            .iter()
            .any(|finding| finding.severity == AuditValidationSeverity::Error);

        AuditEventValidationReport {
            valid,
            event_id: event.event_id.clone(),
            checked_at_unix,
            findings,
        }
    }

    /// Validates an event and returns an error if any rule fails.
    pub fn validate_strict(
        &self,
        event: &AuditEvent,
        checked_at_unix: u64,
    ) -> Result<AuditEventValidationReport, AuditEventValidationError> {
        let report = self.validate(event, checked_at_unix);

        if report.valid {
            Ok(report)
        } else {
            Err(AuditEventValidationError::Rejected(report))
        }
    }
}

fn error_finding(
    code: &str,
    message: impl Into<String>,
) -> AuditValidationFinding {
    AuditValidationFinding {
        code: code.to_owned(),
        severity: AuditValidationSeverity::Error,
        message: message.into(),
    }
}

/// Errors produced by the strict audit validation API.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditEventValidationError {
    #[error("audit event rejected by validation policy")]
    Rejected(AuditEventValidationReport),

    #[error("underlying audit event validation failed: {0}")]
    Event(#[from] AuditEventError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_event::{AuditActorType, AuditEvent};
    use std::collections::BTreeMap;

    fn event(
        action: AuditAction,
        outcome: AuditOutcome,
        timestamp: u64,
    ) -> AuditEvent {
        AuditEvent::new(
            "event-validation-001".to_owned(),
            timestamp,
            "system-001".to_owned(),
            AuditActorType::System,
            action,
            "archive-001".to_owned(),
            outcome,
            Some("correlation-001".to_owned()),
            BTreeMap::new(),
        )
        .unwrap()
    }

    #[test]
    fn valid_event_passes_validation() {
        let validator = AuditEventValidator::default();
        let audit_event = event(
            AuditAction::ArchiveVerified,
            AuditOutcome::Success,
            1_765_000_000,
        );

        let report = validator.validate(&audit_event, 1_765_000_010);

        assert!(report.valid);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn future_timestamp_is_rejected() {
        let validator = AuditEventValidator::default();
        let audit_event = event(
            AuditAction::ArchiveVerified,
            AuditOutcome::Success,
            2_000_000_000,
        );

        let report = validator.validate(&audit_event, 1_765_000_000);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "future_timestamp"
        }));
    }

    #[test]
    fn zero_timestamp_is_rejected_by_default() {
        let validator = AuditEventValidator::default();
        let audit_event = event(
            AuditAction::ArchiveCreated,
            AuditOutcome::Success,
            0,
        );

        let report = validator.validate(&audit_event, 100);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "zero_timestamp"
        }));
    }

    #[test]
    fn missing_correlation_id_can_be_forbidden() {
        let validator = AuditEventValidator::new(
            AuditEventValidationPolicy {
                require_correlation_id: true,
                ..AuditEventValidationPolicy::default()
            },
        );

        let mut audit_event = event(
            AuditAction::ArchiveCreated,
            AuditOutcome::Success,
            100,
        );
        audit_event.correlation_id = None;

        let report = validator.validate(&audit_event, 100);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "missing_correlation_id"
        }));
    }

    #[test]
    fn custom_actions_can_be_rejected() {
        let validator = AuditEventValidator::new(
            AuditEventValidationPolicy {
                reject_custom_actions: true,
                ..AuditEventValidationPolicy::default()
            },
        );

        let audit_event = event(
            AuditAction::Custom,
            AuditOutcome::Success,
            100,
        );

        let report = validator.validate(&audit_event, 100);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "custom_action_forbidden"
        }));
    }

    #[test]
    fn authorization_denial_requires_denied_outcome() {
        let validator = AuditEventValidator::default();
        let audit_event = event(
            AuditAction::UserAuthorizationDenied,
            AuditOutcome::Success,
            100,
        );

        let report = validator.validate(&audit_event, 100);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "authorization_outcome_mismatch"
        }));
    }

    #[test]
    fn strict_validation_returns_rejection() {
        let validator = AuditEventValidator::default();
        let audit_event = event(
            AuditAction::ArchiveVerified,
            AuditOutcome::Success,
            2_000_000_000,
        );

        assert!(matches!(
            validator.validate_strict(&audit_event, 1_765_000_000),
            Err(AuditEventValidationError::Rejected(_))
        ));
    }

    #[test]
    fn exact_future_skew_boundary_is_accepted() {
        let validator = AuditEventValidator::default();
        let now = 1_765_000_000;
        let allowed = now + DEFAULT_MAXIMUM_FUTURE_SKEW_SECONDS;

        let audit_event = event(
            AuditAction::ArchiveVerified,
            AuditOutcome::Success,
            allowed,
        );

        let report = validator.validate(&audit_event, now);

        assert!(report.valid);
    }
}
