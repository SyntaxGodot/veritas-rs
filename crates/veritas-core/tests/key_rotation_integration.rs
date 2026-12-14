use veritas_core::{
    KeyRotationError,
    KeyRotationLog,
    TrustedKeyError,
    TrustedKeyRegistry,
};

fn create_registry() -> TrustedKeyRegistry {
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register("key-a", [1_u8; 32], 100)
        .expect("register key A");

    registry
        .register("key-b", [2_u8; 32], 100)
        .expect("register key B");

    registry
        .register("key-c", [3_u8; 32], 100)
        .expect("register key C");

    registry
}

#[test]
fn records_rotation_between_active_keys() {
    let registry = create_registry();
    let mut log = KeyRotationLog::new();

    let record = log
        .record_rotation(
            &registry,
            "key-a",
            "key-b",
            200,
            "scheduled renewal",
        )
        .expect("record rotation");

    assert_eq!(record.previous_signer_id, "key-a");
    assert_eq!(record.replacement_signer_id, "key-b");
    assert_eq!(record.effective_at_ms, 200);
    assert_eq!(record.sequence, 0);
    assert!(log.validate().is_ok());
}

#[test]
fn supports_multiple_chained_rotations() {
    let registry = create_registry();
    let mut log = KeyRotationLog::new();

    log.record_rotation(
        &registry,
        "key-a",
        "key-b",
        200,
        "first renewal",
    )
    .expect("first rotation");

    log.record_rotation(
        &registry,
        "key-b",
        "key-c",
        300,
        "second renewal",
    )
    .expect("second rotation");

    assert_eq!(log.len(), 2);
    assert_eq!(log.current_rotation_signer(), Some("key-c"));
    assert!(log.validate().is_ok());
}

#[test]
fn rejects_unknown_previous_key() {
    let registry = create_registry();
    let mut log = KeyRotationLog::new();

    assert!(matches!(
        log.record_rotation(
            &registry,
            "unknown-key",
            "key-b",
            200,
            "renewal",
        ),
        Err(KeyRotationError::UntrustedKey(
            TrustedKeyError::UnknownSigner
        ))
    ));
}

#[test]
fn rejects_non_monotonic_rotation_timestamp() {
    let registry = create_registry();
    let mut log = KeyRotationLog::new();

    log.record_rotation(
        &registry,
        "key-a",
        "key-b",
        300,
        "first renewal",
    )
    .expect("first rotation");

    assert_eq!(
        log.record_rotation(
            &registry,
            "key-b",
            "key-c",
            250,
            "second renewal",
        ),
        Err(KeyRotationError::NonMonotonicTimestamp)
    );
}

#[test]
fn previous_key_can_be_revoked_after_rotation() {
    let mut registry = create_registry();
    let mut log = KeyRotationLog::new();

    log.record_rotation(
        &registry,
        "key-a",
        "key-b",
        200,
        "scheduled renewal",
    )
    .expect("record rotation");

    registry
        .revoke("key-a", 200)
        .expect("revoke previous key");

    assert_eq!(
        registry.get_active_key("key-a"),
        Err(TrustedKeyError::RevokedKey)
    );

    assert!(registry.get_active_key("key-b").is_ok());
    assert!(log.validate().is_ok());
}

#[test]
fn rejects_rotation_using_revoked_key() {
    let mut registry = create_registry();

    registry
        .revoke("key-a", 200)
        .expect("revoke key");

    let mut log = KeyRotationLog::new();

    assert!(matches!(
        log.record_rotation(
            &registry,
            "key-a",
            "key-b",
            300,
            "renewal",
        ),
        Err(KeyRotationError::UntrustedKey(
            TrustedKeyError::RevokedKey
        ))
    ));
}
