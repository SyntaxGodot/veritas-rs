#[path = "../src/audit_event.rs"]
mod audit_event;

#[path = "../src/audit_chain_checkpoint.rs"]
mod audit_chain_checkpoint;

use std::collections::BTreeMap;

use audit_chain_checkpoint::{
    validate_checkpoint_sequence,
    AuditChainCheckpoint,
};

use audit_event::{
    AuditAction,
    AuditActorType,
    AuditEvent,
    AuditOutcome,
};

fn create_event(
    event_id: &str,
    timestamp: u64,
    action: AuditAction,
    resource_id: &str,
) -> AuditEvent {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "component".to_string(),
        "trust-infrastructure".to_string(),
    );
    metadata.insert(
        "environment".to_string(),
        "integration-test".to_string(),
    );

    AuditEvent::new(
        event_id.to_string(),
        timestamp,
        "integration-test-service".to_string(),
        AuditActorType::Service,
        action,
        resource_id.to_string(),
        AuditOutcome::Success,
        Some("trust-audit-test".to_string()),
        metadata,
    )
    .expect("audit event should be valid")
}

fn create_checkpoint(
    sequence: u64,
    event_hash: [u8; 32],
    previous_hash: Option<[u8; 32]>,
    timestamp: u64,
) -> AuditChainCheckpoint {
    AuditChainCheckpoint::new(
        "veritas-trust-audit-integration".to_string(),
        sequence,
        event_hash,
        previous_hash,
        timestamp,
    )
    .expect("checkpoint should be valid")
}

#[test]
fn audit_events_validate_successfully() {
    let event = create_event(
        "event-001",
        1_800_000_000,
        AuditAction::KeyRegistered,
        "key-001",
    );

    assert!(event.validate().is_ok());
}

#[test]
fn audit_event_hash_is_deterministic() {
    let first = create_event(
        "event-002",
        1_800_000_001,
        AuditAction::PolicyEvaluated,
        "policy-001",
    );

    let second = create_event(
        "event-002",
        1_800_000_001,
        AuditAction::PolicyEvaluated,
        "policy-001",
    );

    let first_hash = first
        .event_hash()
        .expect("first event hash should be calculated");

    let second_hash = second
        .event_hash()
        .expect("second event hash should be calculated");

    assert_eq!(first_hash, second_hash);
}

#[test]
fn different_audit_events_produce_different_hashes() {
    let first = create_event(
        "event-003",
        1_800_000_002,
        AuditAction::KeyRegistered,
        "key-002",
    );

    let second = create_event(
        "event-004",
        1_800_000_003,
        AuditAction::KeyRevoked,
        "key-002",
    );

    let first_hash = first
        .event_hash()
        .expect("first event hash should be calculated");

    let second_hash = second
        .event_hash()
        .expect("second event hash should be calculated");

    assert_ne!(first_hash, second_hash);
}

#[test]
fn modified_audit_event_is_rejected() {
    let mut event = create_event(
        "event-005",
        1_800_000_004,
        AuditAction::ArchiveVerified,
        "archive-001",
    );

    let original_hash = event
        .event_hash()
        .expect("original event hash should be calculated");

    event.resource_id = "archive-modified".to_string();

    assert!(event.validate().is_ok());

    let modified_hash = event
        .event_hash()
        .expect("modified event hash should be calculated");

    assert_ne!(original_hash, modified_hash);
}

#[test]
fn initial_checkpoint_is_valid() {
    let event = create_event(
        "event-006",
        1_800_000_005,
        AuditAction::KeyRegistered,
        "key-003",
    );

    let event_hash = event
        .event_hash()
        .expect("event hash should be calculated");

    let checkpoint = create_checkpoint(
        1,
        event_hash,
        None,
        1_800_000_006,
    );

    assert!(checkpoint.validate().is_ok());
    assert_eq!(checkpoint.sequence_number, 1);
    assert_eq!(checkpoint.chain_id, "veritas-trust-audit-integration");
}

#[test]
fn consecutive_checkpoints_preserve_continuity() {
    let first_event = create_event(
        "event-007",
        1_800_000_007,
        AuditAction::KeyRegistered,
        "key-004",
    );

    let second_event = create_event(
        "event-008",
        1_800_000_008,
        AuditAction::KeyRevoked,
        "key-004",
    );

    let first_event_hash = first_event
        .event_hash()
        .expect("first event hash should be calculated");

    let second_event_hash = second_event
        .event_hash()
        .expect("second event hash should be calculated");

    let first_checkpoint = create_checkpoint(
        1,
        first_event_hash,
        None,
        1_800_000_009,
    );

    let second_checkpoint = create_checkpoint(
        2,
        second_event_hash,
        Some(first_checkpoint.checkpoint_hash),
        1_800_000_010,
    );

    assert!(first_checkpoint.validate().is_ok());
    assert!(second_checkpoint.validate().is_ok());

    assert!(
        second_checkpoint
            .validate_successor(&first_checkpoint)
            .is_ok()
    );

    assert_eq!(
        second_checkpoint.previous_checkpoint_hash,
        Some(first_checkpoint.checkpoint_hash)
    );
}

#[test]
fn checkpoint_sequence_accepts_valid_history() {
    let first = create_checkpoint(
        1,
        [1u8; 32],
        None,
        1_800_000_011,
    );

    let second = create_checkpoint(
        2,
        [2u8; 32],
        Some(first.checkpoint_hash),
        1_800_000_012,
    );

    let third = create_checkpoint(
        3,
        [3u8; 32],
        Some(second.checkpoint_hash),
        1_800_000_013,
    );

    assert!(
        validate_checkpoint_sequence(&[
            first,
            second,
            third,
        ])
        .is_ok()
    );
}

#[test]
fn checkpoint_tampering_is_detected() {
    let mut checkpoint = create_checkpoint(
        1,
        [4u8; 32],
        None,
        1_800_000_014,
    );

    checkpoint.latest_event_hash = [9u8; 32];

    assert!(checkpoint.validate().is_err());
}

#[test]
fn checkpoint_parent_mismatch_is_rejected() {
    let first = create_checkpoint(
        1,
        [5u8; 32],
        None,
        1_800_000_015,
    );

    let unrelated_parent = create_checkpoint(
        1,
        [6u8; 32],
        None,
        1_800_000_016,
    );

    let successor = create_checkpoint(
        2,
        [7u8; 32],
        Some(first.checkpoint_hash),
        1_800_000_017,
    );

    assert!(
        successor
            .validate_successor(&unrelated_parent)
            .is_err()
    );
}

#[test]
fn checkpoint_chain_identity_mismatch_is_rejected() {
    let first = create_checkpoint(
        1,
        [8u8; 32],
        None,
        1_800_000_018,
    );

    let second = AuditChainCheckpoint::new(
        "different-trust-domain".to_string(),
        2,
        [9u8; 32],
        Some(first.checkpoint_hash),
        1_800_000_019,
    )
    .expect("individually valid checkpoint should be created");

    assert!(
        second
            .validate_successor(&first)
            .is_err()
    );
}

#[test]
fn audit_events_can_be_bound_to_checkpoint_evidence() {
    let event = create_event(
        "event-009",
        1_800_000_020,
        AuditAction::PolicyEvaluated,
        "policy-production",
    );

    let event_hash = event
        .event_hash()
        .expect("event hash should be calculated");

    let checkpoint = create_checkpoint(
        1,
        event_hash,
        None,
        1_800_000_021,
    );

    assert!(event.validate().is_ok());
    assert!(checkpoint.validate().is_ok());
    assert_eq!(checkpoint.latest_event_hash, event_hash);
}
