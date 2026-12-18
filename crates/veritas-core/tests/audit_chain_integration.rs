use veritas_core::audit_chain::{
    AuditChain,
    AuditChainError,
    AUDIT_CHAIN_VERSION,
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
        .append(make_event("event-001", 81, 1_800_000_000_000))
        .unwrap();

    chain
        .append(make_event("event-002", 82, 1_800_000_000_100))
        .unwrap();

    chain
        .append(make_event("event-003", 83, 1_800_000_000_200))
        .unwrap();

    chain
}

#[test]
fn creates_valid_empty_chain() {
    let chain = AuditChain::new();

    assert_eq!(chain.version(), AUDIT_CHAIN_VERSION);
    assert!(chain.is_empty());
    assert!(chain.verify().is_ok());
}

#[test]
fn appends_events_in_sequence() {
    let chain = populated_chain();

    assert_eq!(chain.len(), 3);

    for (index, entry) in chain.entries().iter().enumerate() {
        assert_eq!(entry.sequence(), index as u64);
    }

    assert!(chain.verify().is_ok());
}

#[test]
fn every_entry_links_to_previous_hash() {
    let chain = populated_chain();

    for pair in chain.entries().windows(2) {
        assert_eq!(
            pair[1].previous_hash(),
            pair[0].entry_hash()
        );
    }
}

#[test]
fn latest_hash_matches_last_entry() {
    let chain = populated_chain();

    assert_eq!(
        chain.latest_hash(),
        chain.entries().last().unwrap().entry_hash()
    );
}

#[test]
fn empty_chains_have_identical_genesis_hashes() {
    let first = AuditChain::new();
    let second = AuditChain::new();

    assert_eq!(first.latest_hash(), second.latest_hash());
}

#[test]
fn serialized_chain_round_trip_preserves_integrity() {
    let chain = populated_chain();

    let bytes = serde_json::to_vec(&chain)
        .expect("serialization should succeed");

    let restored: AuditChain = serde_json::from_slice(&bytes)
        .expect("deserialization should succeed");

    assert_eq!(restored, chain);
    assert!(restored.verify().is_ok());
}

#[test]
fn modified_event_is_detected() {
    let chain = populated_chain();

    let mut value = serde_json::to_value(&chain)
        .expect("serialization should succeed");

    value["entries"][0]["event"]["event_id"] =
        serde_json::json!("modified-event");

    let modified: AuditChain = serde_json::from_value(value)
        .expect("modified structure should deserialize");

    assert!(matches!(
        modified.verify(),
        Err(AuditChainError::InvalidEntryHash { sequence: 0 })
    ));
}

#[test]
fn modified_entry_hash_is_detected() {
    let chain = populated_chain();

    let mut value = serde_json::to_value(&chain)
        .expect("serialization should succeed");

    value["entries"][1]["entry_hash"] =
        serde_json::json!("00".repeat(32));

    let modified: AuditChain = serde_json::from_value(value)
        .expect("modified structure should deserialize");

    assert!(matches!(
        modified.verify(),
        Err(AuditChainError::InvalidEntryHash { sequence: 1 })
    ));
}

#[test]
fn modified_previous_hash_is_detected() {
    let chain = populated_chain();

    let mut value = serde_json::to_value(&chain)
        .expect("serialization should succeed");

    value["entries"][1]["previous_hash"] =
        serde_json::json!("11".repeat(32));

    let modified: AuditChain = serde_json::from_value(value)
        .expect("modified structure should deserialize");

    assert!(matches!(
        modified.verify(),
        Err(AuditChainError::InvalidPreviousHash { sequence: 1 })
    ));
}

#[test]
fn modified_sequence_is_detected() {
    let chain = populated_chain();

    let mut value = serde_json::to_value(&chain)
        .expect("serialization should succeed");

    value["entries"][1]["sequence"] = serde_json::json!(7);

    let modified: AuditChain = serde_json::from_value(value)
        .expect("modified structure should deserialize");

    assert!(matches!(
        modified.verify(),
        Err(AuditChainError::InvalidSequence {
            expected: 1,
            actual: 7
        })
    ));
}

#[test]
fn unsupported_chain_version_is_detected() {
    let chain = populated_chain();

    let mut value = serde_json::to_value(&chain)
        .expect("serialization should succeed");

    value["version"] = serde_json::json!(999);

    let modified: AuditChain = serde_json::from_value(value)
        .expect("modified structure should deserialize");

    assert_eq!(
        modified.verify(),
        Err(AuditChainError::UnsupportedVersion(999))
    );
}

#[test]
fn from_entries_accepts_valid_chain() {
    let chain = populated_chain();

    let restored = AuditChain::from_entries(
        chain.version(),
        chain.entries().to_vec(),
    )
    .expect("valid chain should be accepted");

    assert_eq!(restored, chain);
}

#[test]
fn from_entries_rejects_invalid_chain() {
    let chain = populated_chain();
    let mut entries = chain.entries().to_vec();

    let value = serde_json::to_value(&entries[0]).unwrap();
    let mut modified = value;
    modified["entry_hash"] = serde_json::json!("22".repeat(32));

    entries[0] = serde_json::from_value(modified).unwrap();

    assert!(matches!(
        AuditChain::from_entries(chain.version(), entries),
        Err(AuditChainError::InvalidEntryHash { sequence: 0 })
    ));
}

#[test]
fn appended_event_changes_chain_head() {
    let mut chain = AuditChain::new();
    let genesis = chain.latest_hash();

    chain
        .append(make_event("event-head", 84, 1_800_000_000_300))
        .unwrap();

    assert_ne!(chain.latest_hash(), genesis);
    assert!(chain.verify().is_ok());
}
