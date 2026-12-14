use veritas_core::{
    KeyManagementService,
    KeyManagementSnapshot,
    KeyRotationLog,
    SnapshotIntegrity,
    TrustedKeyError,
    TrustedKeyRegistry,
};

fn new_service() -> KeyManagementService {
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register("root-key", [11_u8; 32], 100)
        .expect("register root key");

    registry
        .register("next-key", [22_u8; 32], 100)
        .expect("register next key");

    KeyManagementService::new(registry, KeyRotationLog::new())
}

#[test]
fn registration_exposes_active_key() {
    let service = new_service();

    assert!(service.registry().get_active_key("root-key").is_ok());
}

#[test]
fn rotation_updates_registry_and_history() {
    let mut service = new_service();

    service
        .rotate_key(
            "root-key",
            "next-key",
            200,
            "routine rotation",
        )
        .expect("rotate key");

    assert_eq!(service.rotation_log().len(), 1);

    assert_eq!(
        service.registry().get_active_key("root-key"),
        Err(TrustedKeyError::RevokedKey)
    );

    assert!(service.registry().get_active_key("next-key").is_ok());
}

#[test]
fn snapshot_can_be_restored_and_verified() {
    let mut service = new_service();

    service
        .rotate_key(
            "root-key",
            "next-key",
            200,
            "routine rotation",
        )
        .expect("rotate key");

    let snapshot = KeyManagementSnapshot::from_service(&service);

    let integrity =
        SnapshotIntegrity::calculate(&snapshot).expect("calculate integrity");

    integrity.verify(&snapshot).expect("verify integrity");

    let restored = snapshot.into_service().expect("restore service");

    assert_eq!(restored.rotation_log().len(), 1);
    assert!(restored.registry().get_active_key("next-key").is_ok());
}

#[test]
fn failed_rotation_preserves_active_key() {
    let mut service = new_service();

    let result = service.rotate_key(
        "root-key",
        "missing-key",
        200,
        "invalid rotation",
    );

    assert!(result.is_err());
    assert!(service.registry().get_active_key("root-key").is_ok());
    assert_eq!(service.rotation_log().len(), 0);
}

#[test]
fn rotation_history_remains_valid_after_multiple_operations() {
    let mut service = new_service();

    service
        .rotate_key(
            "root-key",
            "next-key",
            200,
            "routine rotation",
        )
        .expect("rotate first key");

    service
        .register_key("final-key", [33_u8; 32], 250)
        .expect("register final key");

    service
        .rotate_key(
            "next-key",
            "final-key",
            300,
            "second rotation",
        )
        .expect("rotate second key");

    assert_eq!(service.rotation_log().len(), 2);
    assert!(service.rotation_log().validate().is_ok());
    assert!(service.registry().validate().is_ok());
}
