#[path = "../src/audit_chain_checkpoint.rs"]
mod audit_chain_checkpoint;

use audit_chain_checkpoint::{
    validate_checkpoint_sequence,
    AuditChainCheckpoint,
};

fn hash(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn checkpoint(
    sequence: u64,
    event_hash: [u8; 32],
    previous_hash: Option<[u8; 32]>,
    timestamp: u64,
) -> AuditChainCheckpoint {
    AuditChainCheckpoint::new(
        "research-audit-chain",
        sequence,
        event_hash,
        previous_hash,
        timestamp,
    )
    .expect("checkpoint creation should succeed")
}

#[test]
fn creates_and_validates_initial_checkpoint() {
    let checkpoint = checkpoint(1, hash(1), None, 1_000);

    assert!(checkpoint.validate().is_ok());
    assert_eq!(checkpoint.sequence_number, 1);
    assert_eq!(checkpoint.chain_id, "research-audit-chain");
    assert!(checkpoint.previous_checkpoint_hash.is_none());
}

#[test]
fn rejects_modified_checkpoint_hash() {
    let mut checkpoint = checkpoint(1, hash(1), None, 1_000);

    checkpoint.checkpoint_hash[0] ^= 0xFF;

    assert!(checkpoint.validate().is_err());
}

#[test]
fn validates_successor_relationship() {
    let first = checkpoint(1, hash(1), None, 1_000);

    let second = checkpoint(
        2,
        hash(2),
        Some(first.checkpoint_hash),
        2_000,
    );

    assert!(first.validate_successor(&second).is_ok());
}

#[test]
fn rejects_successor_with_wrong_parent() {
    let first = checkpoint(1, hash(1), None, 1_000);

    let second = checkpoint(
        2,
        hash(2),
        Some(hash(99)),
        2_000,
    );

    assert!(first.validate_successor(&second).is_err());
}

#[test]
fn rejects_successor_from_another_chain() {
    let first = checkpoint(1, hash(1), None, 1_000);

    let second = AuditChainCheckpoint::new(
        "different-audit-chain",
        2,
        hash(2),
        Some(first.checkpoint_hash),
        2_000,
    )
    .expect("checkpoint creation should succeed");

    assert!(first.validate_successor(&second).is_err());
}

#[test]
fn validates_ordered_checkpoint_sequence() {
    let first = checkpoint(1, hash(1), None, 1_000);

    let second = checkpoint(
        2,
        hash(2),
        Some(first.checkpoint_hash),
        2_000,
    );

    let third = checkpoint(
        3,
        hash(3),
        Some(second.checkpoint_hash),
        3_000,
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
fn rejects_sequence_with_invalid_parent_link() {
    let first = checkpoint(1, hash(1), None, 1_000);

    let second = checkpoint(
        2,
        hash(2),
        Some(hash(77)),
        2_000,
    );

    assert!(
        validate_checkpoint_sequence(&[
            first,
            second,
        ])
        .is_err()
    );
}

#[test]
fn rejects_empty_checkpoint_sequence() {
    assert!(validate_checkpoint_sequence(&[]).is_err());
}
