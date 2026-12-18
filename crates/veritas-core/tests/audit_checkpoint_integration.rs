use veritas_core::audit_chain::AuditChain;
use veritas_core::audit_checkpoint::{
    AuditCheckpoint,
    AuditCheckpointError,
    AUDIT_CHECKPOINT_VERSION,
};
use veritas_core::key_fingerprint::{
    fingerprint_public_key,
    KeyAlgorithm,
};
use veritas_core::trust_audit_event::{
    TrustAuditAction,
    TrustAuditDetail,
    TrustAuditEvent,
    TrustAuditOutcome,
};
use veritas_core::trusted_signer_registry::TrustLevel;

fn make_event(id: &str, seed: u8, timestamp: u64) -> TrustAuditEvent {
    let fingerprint =
        fingerprint_public_key(KeyAlgorithm::Ed25519, &[seed; 32])
            .expect("fingerprint creation should succeed");

    TrustAuditEvent::new(
        id,
        timestamp,
        TrustAuditAction::SignerRegistered,
        TrustAuditOutcome::Success,
        fingerprint,
        TrustAuditDetail::registry_change(
            None,
            Some(TrustLevel::Trusted),
        ),
    )
    .expect("event creation should succeed")
}

fn populated_chain() -> AuditChain {
    let mut chain = AuditChain::new();

    chain
        .append(make_event("checkpoint-event-1", 101, 1_800_000_000_000))
        .unwrap();

    chain
        .append(make_event("checkpoint-event-2", 102, 1_800_000_000_100))
        .unwrap();

    chain
        .append(make_event("checkpoint-event-3", 103, 1_800_000_000_200))
        .unwrap();

    chain
}

#[test]
fn checkpoint_contains_correct_metadata() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    assert_eq!(checkpoint.version(), AUDIT_CHECKPOINT_VERSION);
    assert_eq!(checkpoint.entry_count(), 3);
    assert_eq!(checkpoint.latest_sequence(), Some(2));
    assert_eq!(checkpoint.chain_head(), chain.latest_hash());
    assert!(checkpoint.validate().is_ok());
}

#[test]
fn checkpoint_verifies_original_chain() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    assert!(checkpoint.verify_chain(&chain).is_ok());
}

#[test]
fn checkpoint_detects_different_chain() {
    let original = populated_chain();
    let checkpoint = AuditCheckpoint::create(&original).unwrap();

    let mut different = AuditChain::new();

    different
        .append(make_event("different-event-1", 104, 1_800_000_000_300))
        .unwrap();

    different
        .append(make_event("different-event-2", 105, 1_800_000_000_400))
        .unwrap();

    different
        .append(make_event("different-event-3", 106, 1_800_000_000_500))
        .unwrap();

    assert_eq!(
        checkpoint.verify_chain(&different),
        Err(AuditCheckpointError::ChainHeadMismatch)
    );
}

#[test]
fn checkpoint_detects_shorter_chain() {
    let original = populated_chain();
    let checkpoint = AuditCheckpoint::create(&original).unwrap();

    let mut shorter = AuditChain::new();

    shorter
        .append(make_event("short-chain-event", 107, 1_800_000_000_600))
        .unwrap();

    assert_eq!(
        checkpoint.verify_chain(&shorter),
        Err(AuditCheckpointError::EntryCountMismatch)
    );
}

#[test]
fn checkpoint_detects_extended_chain() {
    let original = populated_chain();
    let checkpoint = AuditCheckpoint::create(&original).unwrap();

    let mut extended = original.clone();

    extended
        .append(make_event("extension-event", 108, 1_800_000_000_700))
        .unwrap();

    assert_eq!(
        checkpoint.verify_chain(&extended),
        Err(AuditCheckpointError::EntryCountMismatch)
    );
}

#[test]
fn empty_chain_checkpoint_is_valid() {
    let chain = AuditChain::new();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    assert_eq!(checkpoint.entry_count(), 0);
    assert_eq!(checkpoint.latest_sequence(), None);
    assert!(checkpoint.verify_chain(&chain).is_ok());
}

#[test]
fn checkpoint_survives_serialization_round_trip() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    let bytes = serde_json::to_vec(&checkpoint).unwrap();

    let restored: AuditCheckpoint =
        serde_json::from_slice(&bytes).unwrap();

    assert_eq!(restored, checkpoint);
    assert!(restored.verify_chain(&chain).is_ok());
}

#[test]
fn checkpoint_head_tampering_is_detected() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    let mut value = serde_json::to_value(&checkpoint).unwrap();
    value["chain_head"] = serde_json::json!("cd".repeat(32));

    let altered: AuditCheckpoint = serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.validate(),
        Err(AuditCheckpointError::InvalidCheckpointHash)
    );
}

#[test]
fn checkpoint_version_tampering_is_detected() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    let mut value = serde_json::to_value(&checkpoint).unwrap();
    value["version"] = serde_json::json!(999);

    let altered: AuditCheckpoint = serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.validate(),
        Err(AuditCheckpointError::UnsupportedCheckpointVersion(999))
    );
}

#[test]
fn latest_sequence_must_match_entry_count() {
    let chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    let mut value = serde_json::to_value(&checkpoint).unwrap();
    value["latest_sequence"] = serde_json::json!(99);

    let altered: AuditCheckpoint = serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.validate(),
        Err(AuditCheckpointError::InvalidLatestSequence)
    );
}

#[test]
fn checkpoint_hash_is_deterministic_for_same_chain() {
    let chain = populated_chain();

    let first = AuditCheckpoint::create(&chain).unwrap();
    let second = AuditCheckpoint::create(&chain).unwrap();

    assert_eq!(first.checkpoint_hash(), second.checkpoint_hash());
    assert_eq!(first.chain_head(), second.chain_head());
}

#[test]
fn checkpoint_is_independent_of_later_chain_mutations() {
    let mut chain = populated_chain();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    chain
        .append(make_event("later-event", 109, 1_800_000_000_800))
        .unwrap();

    assert_eq!(
        checkpoint.verify_chain(&chain),
        Err(AuditCheckpointError::EntryCountMismatch)
    );
}
