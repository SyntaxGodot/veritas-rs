use std::sync::Arc;
use std::thread;

use veritas_core::anchor_policy::AnchorPolicyDecision;
use veritas_core::anchor_policy_audit::{
    AnchorPolicyAuditEvent,
    AnchorPolicyAuditLog,
    AnchorPolicyAuditOutcome,
};
use veritas_core::anchor_policy_audit_store::{
    AnchorPolicyAuditStore,
    AnchorPolicyAuditStoreError,
    InMemoryAnchorPolicyAuditStore,
};
use veritas_core::anchor_policy_evaluator::AnchorPolicyEvaluation;

fn event(sequence: u64) -> AnchorPolicyAuditEvent {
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
fn stores_and_retrieves_audit_events() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();

    let retrieved = store.get(1).unwrap();

    assert_eq!(retrieved.sequence(), 1);
    assert_eq!(
        retrieved.outcome(),
        &AnchorPolicyAuditOutcome::Accepted
    );
}

#[test]
fn rejects_duplicate_sequence_numbers() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();

    let result = store.append(event(1));

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditStoreError::SequenceConflict(1))
    ));
}

#[test]
fn rejects_non_sequential_events() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    let result = store.append(event(3));

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditStoreError::SequenceConflict(3))
    ));
}

#[test]
fn stores_events_in_sorted_order() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();
    store.append(event(2)).unwrap();
    store.append(event(3)).unwrap();

    let events = store.events().unwrap();

    let sequences: Vec<u64> = events
        .iter()
        .map(|item| item.sequence())
        .collect();

    assert_eq!(sequences, vec![1, 2, 3]);
}

#[test]
fn missing_event_returns_error() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    assert!(matches!(
        store.get(99),
        Err(AnchorPolicyAuditStoreError::EventNotFound(99))
    ));
}

#[test]
fn empty_store_reports_empty() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    assert!(store.is_empty().unwrap());
    assert_eq!(store.len().unwrap(), 0);
}

#[test]
fn store_reports_correct_length() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();
    store.append(event(2)).unwrap();

    assert_eq!(store.len().unwrap(), 2);
    assert!(!store.is_empty().unwrap());
}

#[test]
fn exports_stored_events_as_audit_log() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();
    store.append(event(2)).unwrap();

    let log = store.export_log().unwrap();

    assert_eq!(log.len(), 2);
    assert!(log.validate().is_ok());
}

#[test]
fn initializes_store_from_existing_log() {
    let mut log = AnchorPolicyAuditLog::new();

    let first = AnchorPolicyEvaluation::new(
        "production",
        1,
        AnchorPolicyDecision::Accepted,
    );

    let second = AnchorPolicyEvaluation::new(
        "research",
        2,
        AnchorPolicyDecision::Accepted,
    );

    log.append(&first, 1000).unwrap();
    log.append(&second, 2000).unwrap();

    let store = InMemoryAnchorPolicyAuditStore::from_log(&log).unwrap();

    assert_eq!(store.len().unwrap(), 2);
    assert_eq!(store.get(2).unwrap().policy_name(), "research");
}

#[test]
fn concurrent_reads_are_supported() {
    let store = Arc::new(InMemoryAnchorPolicyAuditStore::new());

    store.append(event(1)).unwrap();

    let mut handles = Vec::new();

    for _ in 0..8 {
        let shared_store = Arc::clone(&store);

        handles.push(thread::spawn(move || {
            shared_store.get(1).unwrap().sequence()
        }));
    }

    for handle in handles {
        assert_eq!(handle.join().unwrap(), 1);
    }
}

#[test]
fn concurrent_writes_preserve_sequence_invariant() {
    let store = Arc::new(InMemoryAnchorPolicyAuditStore::new());

    let mut handles = Vec::new();

    for _ in 1..=8 {
        let shared_store = Arc::clone(&store);

        handles.push(thread::spawn(move || {
            shared_store.append(event(1))
        }));
    }

    let successes = handles
        .into_iter()
        .filter(|handle| {
            handle.join().unwrap().is_ok()
        })
        .count();

    assert_eq!(successes, 1);
    assert_eq!(store.len().unwrap(), 1);
}

#[test]
fn stored_event_validation_is_preserved() {
    let store = InMemoryAnchorPolicyAuditStore::new();

    store.append(event(1)).unwrap();

    let retrieved = store.get(1).unwrap();

    assert!(retrieved.validate().is_ok());
}
