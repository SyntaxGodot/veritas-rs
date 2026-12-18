use serde::{Deserialize, Serialize};

use crate::anchor_policy::{
    AnchorPolicyDecision,
    AnchorPolicyRejection,
    AnchorPolicyWarning,
};
use crate::anchor_policy_evaluator::AnchorPolicyEvaluation;

pub const ANCHOR_POLICY_AUDIT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorPolicyAuditOutcome {
    Accepted,
    AcceptedWithWarnings,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditEvent {
    version: u32,
    sequence: u64,
    policy_name: String,
    policy_revision: u64,
    outcome: AnchorPolicyAuditOutcome,
    rejection: Option<String>,
    warnings: Vec<String>,
    recorded_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyAuditError {
    InvalidPolicyName,
    InvalidSequence,
    InvalidRevision,
    InvalidEventVersion(u32),
    SequenceOverflow,
}

impl std::fmt::Display for AnchorPolicyAuditError {
    fn fmt(
        &self,
        formatter: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::InvalidPolicyName => {
                write!(formatter, "policy name cannot be empty")
            }
            Self::InvalidSequence => {
                write!(formatter, "audit sequence must be greater than zero")
            }
            Self::InvalidRevision => {
                write!(formatter, "policy revision must be greater than zero")
            }
            Self::InvalidEventVersion(version) => {
                write!(formatter, "unsupported audit event version: {version}")
            }
            Self::SequenceOverflow => {
                write!(formatter, "audit sequence overflow")
            }
        }
    }
}

impl std::error::Error for AnchorPolicyAuditError {}

impl AnchorPolicyAuditEvent {
    pub fn from_evaluation(
        sequence: u64,
        evaluation: &AnchorPolicyEvaluation,
        recorded_at_unix_ms: u64,
    ) -> Result<Self, AnchorPolicyAuditError> {
        if sequence == 0 {
            return Err(AnchorPolicyAuditError::InvalidSequence);
        }

        if evaluation.policy_name().trim().is_empty() {
            return Err(AnchorPolicyAuditError::InvalidPolicyName);
        }

        if evaluation.policy_revision() == 0 {
            return Err(AnchorPolicyAuditError::InvalidRevision);
        }

        let (outcome, rejection, warnings) = match evaluation.decision() {
            AnchorPolicyDecision::Accepted => (
                AnchorPolicyAuditOutcome::Accepted,
                None,
                Vec::new(),
            ),
            AnchorPolicyDecision::AcceptedWithWarnings(warnings) => (
                AnchorPolicyAuditOutcome::AcceptedWithWarnings,
                None,
                warnings
                    .iter()
                    .map(warning_description)
                    .collect(),
            ),
            AnchorPolicyDecision::Rejected(reason) => (
                AnchorPolicyAuditOutcome::Rejected,
                Some(reason.to_string()),
                Vec::new(),
            ),
        };

        Ok(Self {
            version: ANCHOR_POLICY_AUDIT_VERSION,
            sequence,
            policy_name: evaluation.policy_name().to_owned(),
            policy_revision: evaluation.policy_revision(),
            outcome,
            rejection,
            warnings,
            recorded_at_unix_ms,
        })
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditError> {
        if self.version != ANCHOR_POLICY_AUDIT_VERSION {
            return Err(
                AnchorPolicyAuditError::InvalidEventVersion(self.version)
            );
        }

        if self.sequence == 0 {
            return Err(AnchorPolicyAuditError::InvalidSequence);
        }

        if self.policy_name.trim().is_empty() {
            return Err(AnchorPolicyAuditError::InvalidPolicyName);
        }

        if self.policy_revision == 0 {
            return Err(AnchorPolicyAuditError::InvalidRevision);
        }

        match self.outcome {
            AnchorPolicyAuditOutcome::Accepted
            | AnchorPolicyAuditOutcome::AcceptedWithWarnings => {
                if self.rejection.is_some() {
                    return Err(AnchorPolicyAuditError::InvalidEventVersion(
                        self.version,
                    ));
                }
            }
            AnchorPolicyAuditOutcome::Rejected => {
                if self.rejection.as_ref().is_none_or(String::is_empty) {
                    return Err(AnchorPolicyAuditError::InvalidEventVersion(
                        self.version,
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn version(&self) -> u32 {
        self.version
    }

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
}

fn warning_description(warning: &AnchorPolicyWarning) -> String {
    match warning {
        AnchorPolicyWarning::UnknownProvider(provider) => {
            format!("unknown provider accepted with warning: {provider}")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditLog {
    version: u32,
    events: Vec<AnchorPolicyAuditEvent>,
}

impl Default for AnchorPolicyAuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AnchorPolicyAuditLog {
    pub fn new() -> Self {
        Self {
            version: ANCHOR_POLICY_AUDIT_VERSION,
            events: Vec::new(),
        }
    }

    pub fn append(
        &mut self,
        evaluation: &AnchorPolicyEvaluation,
        recorded_at_unix_ms: u64,
    ) -> Result<&AnchorPolicyAuditEvent, AnchorPolicyAuditError> {
        let sequence = self
            .events
            .last()
            .map_or(Some(1), |event| event.sequence().checked_add(1))
            .ok_or(AnchorPolicyAuditError::SequenceOverflow)?;

        let event = AnchorPolicyAuditEvent::from_evaluation(
            sequence,
            evaluation,
            recorded_at_unix_ms,
        )?;

        event.validate()?;
        self.events.push(event);

        Ok(self.events.last().expect("event was just appended"))
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditError> {
        if self.version != ANCHOR_POLICY_AUDIT_VERSION {
            return Err(
                AnchorPolicyAuditError::InvalidEventVersion(self.version)
            );
        }

        for (index, event) in self.events.iter().enumerate() {
            event.validate()?;

            let expected_sequence = (index as u64)
                .checked_add(1)
                .ok_or(AnchorPolicyAuditError::SequenceOverflow)?;

            if event.sequence() != expected_sequence {
                return Err(AnchorPolicyAuditError::InvalidSequence);
            }
        }

        Ok(())
    }

    pub fn events(&self) -> &[AnchorPolicyAuditEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn version(&self) -> u32 {
        self.version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted_evaluation() -> AnchorPolicyEvaluation {
        AnchorPolicyEvaluation::new(
            "production",
            1,
            AnchorPolicyDecision::Accepted,
        )
    }

    fn rejected_evaluation() -> AnchorPolicyEvaluation {
        AnchorPolicyEvaluation::new(
            "production",
            2,
            AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::SignatureNotVerified,
            ),
        )
    }

    #[test]
    fn creates_accepted_event() {
        let event = AnchorPolicyAuditEvent::from_evaluation(
            1,
            &accepted_evaluation(),
            1000,
        )
        .unwrap();

        assert_eq!(
            event.outcome(),
            &AnchorPolicyAuditOutcome::Accepted
        );
        assert!(event.rejection().is_none());
        assert!(event.validate().is_ok());
    }

    #[test]
    fn creates_rejected_event() {
        let event = AnchorPolicyAuditEvent::from_evaluation(
            1,
            &rejected_evaluation(),
            1000,
        )
        .unwrap();

        assert_eq!(
            event.outcome(),
            &AnchorPolicyAuditOutcome::Rejected
        );
        assert!(event.rejection().is_some());
        assert!(event.validate().is_ok());
    }

    #[test]
    fn rejects_zero_sequence() {
        let result = AnchorPolicyAuditEvent::from_evaluation(
            0,
            &accepted_evaluation(),
            1000,
        );

        assert!(matches!(
            result,
            Err(AnchorPolicyAuditError::InvalidSequence)
        ));
    }

    #[test]
    fn log_appends_sequential_events() {
        let mut log = AnchorPolicyAuditLog::new();

        log.append(&accepted_evaluation(), 1000).unwrap();
        log.append(&rejected_evaluation(), 2000).unwrap();

        assert_eq!(log.len(), 2);
        assert_eq!(log.events()[0].sequence(), 1);
        assert_eq!(log.events()[1].sequence(), 2);
    }

    #[test]
    fn validates_complete_log() {
        let mut log = AnchorPolicyAuditLog::new();

        log.append(&accepted_evaluation(), 1000).unwrap();
        log.append(&rejected_evaluation(), 2000).unwrap();

        assert!(log.validate().is_ok());
    }

    #[test]
    fn empty_log_is_valid() {
        let log = AnchorPolicyAuditLog::new();

        assert!(log.is_empty());
        assert!(log.validate().is_ok());
    }

    #[test]
    fn exposes_recording_timestamp() {
        let event = AnchorPolicyAuditEvent::from_evaluation(
            1,
            &accepted_evaluation(),
            987654,
        )
        .unwrap();

        assert_eq!(event.recorded_at_unix_ms(), 987654);
    }
}
