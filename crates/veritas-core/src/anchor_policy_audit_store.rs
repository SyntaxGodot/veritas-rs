use std::collections::BTreeMap;
use std::sync::RwLock;

use crate::anchor_policy_audit::{
    AnchorPolicyAuditEvent,
    AnchorPolicyAuditLog,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyAuditStoreError {
    InvalidEvent(String),
    SequenceConflict(u64),
    EventNotFound(u64),
    StorageUnavailable,
    SequenceOverflow,
}

impl std::fmt::Display for AnchorPolicyAuditStoreError {
    fn fmt(
        &self,
        formatter: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        match self {
            Self::InvalidEvent(message) => {
                write!(formatter, "invalid audit event: {message}")
            }
            Self::SequenceConflict(sequence) => {
                write!(formatter, "audit sequence conflict: {sequence}")
            }
            Self::EventNotFound(sequence) => {
                write!(formatter, "audit event not found: {sequence}")
            }
            Self::StorageUnavailable => {
                write!(formatter, "audit storage lock unavailable")
            }
            Self::SequenceOverflow => {
                write!(formatter, "audit sequence overflow")
            }
        }
    }
}

impl std::error::Error for AnchorPolicyAuditStoreError {}

pub trait AnchorPolicyAuditStore: Send + Sync {
    fn append(
        &self,
        event: AnchorPolicyAuditEvent,
    ) -> Result<(), AnchorPolicyAuditStoreError>;

    fn get(
        &self,
        sequence: u64,
    ) -> Result<AnchorPolicyAuditEvent, AnchorPolicyAuditStoreError>;

    fn events(
        &self,
    ) -> Result<Vec<AnchorPolicyAuditEvent>, AnchorPolicyAuditStoreError>;

    fn len(&self) -> Result<usize, AnchorPolicyAuditStoreError>;

    fn is_empty(&self) -> Result<bool, AnchorPolicyAuditStoreError> {
        Ok(self.len()? == 0)
    }
}

#[derive(Debug, Default)]
pub struct InMemoryAnchorPolicyAuditStore {
    events: RwLock<BTreeMap<u64, AnchorPolicyAuditEvent>>,
}

impl InMemoryAnchorPolicyAuditStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_log(
        log: &AnchorPolicyAuditLog,
    ) -> Result<Self, AnchorPolicyAuditStoreError> {
        let store = Self::new();

        for event in log.events() {
            store.append(event.clone())?;
        }

        Ok(store)
    }

    pub fn export_log(
        &self,
    ) -> Result<AnchorPolicyAuditLog, AnchorPolicyAuditStoreError> {
        let events = self.events()?;
        let mut log = AnchorPolicyAuditLog::new();

        for event in events {
            let expected = log.len() as u64 + 1;

            if event.sequence() != expected {
                return Err(
                    AnchorPolicyAuditStoreError::SequenceConflict(
                        event.sequence(),
                    ),
                );
            }

            // Reconstruct the log through the public event representation.
            // The store intentionally does not mutate existing event fields.
            log.append(
                &crate::anchor_policy_evaluator::AnchorPolicyEvaluation::new(
                    event.policy_name(),
                    event.policy_revision(),
                    match event.outcome() {
                        crate::anchor_policy_audit::AnchorPolicyAuditOutcome::Accepted => {
                            crate::anchor_policy::AnchorPolicyDecision::Accepted
                        }
                        crate::anchor_policy_audit::AnchorPolicyAuditOutcome::AcceptedWithWarnings => {
                            crate::anchor_policy::AnchorPolicyDecision::AcceptedWithWarnings(
                                event
                                    .warnings()
                                    .iter()
                                    .map(|warning| {
                                        crate::anchor_policy::AnchorPolicyWarning::UnknownProvider(
                                            warning.clone(),
                                        )
                                    })
                                    .collect(),
                            )
                        }
                        crate::anchor_policy_audit::AnchorPolicyAuditOutcome::Rejected => {
                            crate::anchor_policy::AnchorPolicyDecision::Rejected(
                                crate::anchor_policy::AnchorPolicyRejection::InvalidPolicy(
                                    event.rejection().unwrap_or("unknown rejection").to_owned(),
                                ),
                            )
                        }
                    },
                ),
                event.recorded_at_unix_ms(),
            )
            .map_err(|error| {
                AnchorPolicyAuditStoreError::InvalidEvent(error.to_string())
            })?;
        }

        Ok(log)
    }
}

impl AnchorPolicyAuditStore for InMemoryAnchorPolicyAuditStore {
    fn append(
        &self,
        event: AnchorPolicyAuditEvent,
    ) -> Result<(), AnchorPolicyAuditStoreError> {
        event
            .validate()
            .map_err(|error| {
                AnchorPolicyAuditStoreError::InvalidEvent(error.to_string())
            })?;

        let mut events = self
            .events
            .write()
            .map_err(|_| AnchorPolicyAuditStoreError::StorageUnavailable)?;

        let expected_sequence = match events.last_key_value() {
            Some((sequence, _)) => sequence
                .checked_add(1)
                .ok_or(AnchorPolicyAuditStoreError::SequenceOverflow)?,
            None => 1,
        };

        if event.sequence() != expected_sequence {
            return Err(
                AnchorPolicyAuditStoreError::SequenceConflict(
                    event.sequence(),
                ),
            );
        }

        events.insert(event.sequence(), event);

        Ok(())
    }

    fn get(
        &self,
        sequence: u64,
    ) -> Result<AnchorPolicyAuditEvent, AnchorPolicyAuditStoreError> {
        let events = self
            .events
            .read()
            .map_err(|_| AnchorPolicyAuditStoreError::StorageUnavailable)?;

        events
            .get(&sequence)
            .cloned()
            .ok_or(AnchorPolicyAuditStoreError::EventNotFound(sequence))
    }

    fn events(
        &self,
    ) -> Result<Vec<AnchorPolicyAuditEvent>, AnchorPolicyAuditStoreError> {
        let events = self
            .events
            .read()
            .map_err(|_| AnchorPolicyAuditStoreError::StorageUnavailable)?;

        Ok(events.values().cloned().collect())
    }

    fn len(&self) -> Result<usize, AnchorPolicyAuditStoreError> {
        let events = self
            .events
            .read()
            .map_err(|_| AnchorPolicyAuditStoreError::StorageUnavailable)?;

        Ok(events.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor_policy::AnchorPolicyDecision;
    use crate::anchor_policy_evaluator::AnchorPolicyEvaluation;

    fn accepted_event(sequence: u64) -> AnchorPolicyAuditEvent {
        let evaluation = AnchorPolicyEvaluation::new(
            "production",
            1,
            AnchorPolicyDecision::Accepted,
        );

        AnchorPolicyAuditEvent::from_evaluation(
            sequence,
            &evaluation,
            sequence * 1000,
        )
        .unwrap()
    }

    #[test]
    fn appends_and_retrieves_event() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        store.append(accepted_event(1)).unwrap();

        assert_eq!(store.get(1).unwrap().sequence(), 1);
    }

    #[test]
    fn rejects_duplicate_sequence() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        store.append(accepted_event(1)).unwrap();

        let result = store.append(accepted_event(1));

        assert!(matches!(
            result,
            Err(AnchorPolicyAuditStoreError::SequenceConflict(1))
        ));
    }

    #[test]
    fn rejects_sequence_gap() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        let result = store.append(accepted_event(2));

        assert!(matches!(
            result,
            Err(AnchorPolicyAuditStoreError::SequenceConflict(2))
        ));
    }

    #[test]
    fn returns_events_in_sequence_order() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        store.append(accepted_event(1)).unwrap();
        store.append(accepted_event(2)).unwrap();

        let events = store.events().unwrap();

        assert_eq!(events[0].sequence(), 1);
        assert_eq!(events[1].sequence(), 2);
    }

    #[test]
    fn reports_store_length() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        store.append(accepted_event(1)).unwrap();

        assert_eq!(store.len().unwrap(), 1);
        assert!(!store.is_empty().unwrap());
    }

    #[test]
    fn reports_missing_event() {
        let store = InMemoryAnchorPolicyAuditStore::new();

        assert!(matches!(
            store.get(10),
            Err(AnchorPolicyAuditStoreError::EventNotFound(10))
        ));
    }
}
