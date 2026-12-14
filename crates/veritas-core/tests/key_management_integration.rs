use veritas_core::{
    KeyManagementError,
    KeyManagementService,
    KeyRotationLog,
    TrustedKeyError,
    TrustedKeyRegistry,
};

fn create_service() -> KeyManagementService {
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

    KeyManagementService::new(
        registry,
        KeyRotationLog::new(),
    )
}

#[test]
fn rotates_key_and_revokes_previous_key() {
    let mut service = create_service();

    service
        .rotate_key(
            "key-a",
            "key-b",
            200,
            "scheduled renewal",
        )
        .expect("rotation");

    assert_eq!(
        service.registry().get_active_key("key-a"),
        Err(TrustedKeyError::RevokedKey)
    );

    assert!(service.registry().get_active_key("key-b").is_ok());

    assert_eq!(service.rotation_log().len(), 1);
    assert!(service.rotation_log().validate().is_ok());
}

#[test]
fn failed_rotation_does_not_modify_registry_or_history() {
    let mut service = create_service();

    let result = service.rotate_key(
        "key-a",
        "unknown-key",
        200,
        "invalid replacement",
    );

    assert_eq!(
        result,
        Err(KeyManagementError::InvalidReplacementKey(
            TrustedKeyError::UnknownSigner
        ))
    );

    assert!(service.registry().get_active_key("key-a").is_ok());
    assert_eq!(service.rotation_log().len(), 0);
}

#[test]
fn rejects_rotation_before_registration_time() {
    let mut service = create_service();

    assert_eq!(
        service.rotate_key(
            "key-a",
            "key-b",
            50,
            "invalid timestamp",
        ),
        Err(KeyManagementError::InvalidEffectiveTime)
    );

    assert!(service.registry().get_active_key("key-a").is_ok());
    assert_eq!(service.rotation_log().len(), 0);
}

#[test]
fn supports_sequential_atomic_rotations() {
    let mut service = create_service();

    service
        .rotate_key("key-a", "key-b", 200, "first renewal")
        .expect("first rotation");

    service
        .rotate_key("key-b", "key-c", 300, "second renewal")
        .expect("second rotation");

    assert_eq!(
        service.registry().get_active_key("key-a"),
        Err(TrustedKeyError::RevokedKey)
    );

    assert_eq!(
        service.registry().get_active_key("key-b"),
        Err(TrustedKeyError::RevokedKey)
    );

    assert!(service.registry().get_active_key("key-c").is_ok());
    assert_eq!(service.rotation_log().len(), 2);
}

#[test]
fn rejects_rotation_from_revoked_key_without_mutation() {
    let mut service = create_service();

    service
        .rotate_key("key-a", "key-b", 200, "first renewal")
        .expect("first rotation");

    let result = service.rotate_key(
        "key-a",
        "key-c",
        300,
        "invalid second rotation",
    );

    assert_eq!(
        result,
        Err(KeyManagementError::InvalidPreviousKey(
            TrustedKeyError::RevokedKey
        ))
    );

    assert_eq!(service.rotation_log().len(), 1);
    assert!(service.registry().get_active_key("key-c").is_ok());
}
