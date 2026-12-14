use std::fs;

use veritas_core::{
    KeyManagementError,
    KeyManagementService,
    KeyManagementSnapshot,
    KeyManagementStorageError,
    KeyRotationLog,
    TrustedKeyError,
    TrustedKeyRegistry,
    KEY_MANAGEMENT_SCHEMA_VERSION,
};

fn create_service() -> KeyManagementService {
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register("key-a", [1_u8; 32], 100)
        .expect("register key A");

    registry
        .register("key-b", [2_u8; 32], 100)
        .expect("register key B");

    let mut service =
        KeyManagementService::new(registry, KeyRotationLog::new());

    service
        .rotate_key("key-a", "key-b", 200, "scheduled renewal")
        .expect("rotate key");

    service
}

fn temporary_path(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "veritas-rs-{label}-{}.json",
        std::process::id()
    ))
}

#[test]
fn snapshot_roundtrip_preserves_registry_and_history() {
    let path = temporary_path("roundtrip");
    let _ = fs::remove_file(&path);

    let service = create_service();
    let snapshot = KeyManagementSnapshot::from_service(&service);

    snapshot.save_new(&path).expect("save snapshot");

    let loaded =
        KeyManagementSnapshot::load(&path).expect("load snapshot");

    assert_eq!(
        loaded.schema_version,
        KEY_MANAGEMENT_SCHEMA_VERSION
    );
    assert_eq!(loaded.rotation_log.len(), 1);
    assert!(
        loaded.registry
            .get_active_key("key-b")
            .is_ok()
    );
    assert_eq!(
        loaded.registry.get_active_key("key-a"),
        Err(TrustedKeyError::RevokedKey)
    );

    let restored = loaded.into_service().expect("restore service");

    assert_eq!(restored.rotation_log().len(), 1);
    assert!(restored.registry().get_active_key("key-b").is_ok());

    fs::remove_file(path).expect("remove test snapshot");
}

#[test]
fn refuses_to_overwrite_existing_snapshot() {
    let path = temporary_path("no-overwrite");
    let _ = fs::remove_file(&path);

    let snapshot =
        KeyManagementSnapshot::from_service(&create_service());

    snapshot.save_new(&path).expect("first save");

    let result = snapshot.save_new(&path);

    assert!(matches!(
        result,
        Err(KeyManagementStorageError::DestinationExists)
    ));

    fs::remove_file(path).expect("remove test snapshot");
}

#[test]
fn rejects_unsupported_snapshot_schema() {
    let mut snapshot =
        KeyManagementSnapshot::from_service(&create_service());

    snapshot.schema_version = KEY_MANAGEMENT_SCHEMA_VERSION + 1;

    assert!(matches!(
        snapshot.validate(),
        Err(KeyManagementStorageError::UnsupportedSchema(_))
    ));
}

#[test]
fn rejects_malformed_snapshot_json() {
    let path = temporary_path("malformed");

    fs::write(&path, b"{ invalid json")
        .expect("write malformed fixture");

    let result = KeyManagementSnapshot::load(&path);

    assert!(matches!(
        result,
        Err(KeyManagementStorageError::Serialization(_))
    ));

    fs::remove_file(path).expect("remove malformed fixture");
}

#[test]
fn restored_service_can_continue_key_rotation() {
    let path = temporary_path("continue-rotation");
    let _ = fs::remove_file(&path);

    let snapshot =
        KeyManagementSnapshot::from_service(&create_service());

    snapshot.save_new(&path).expect("save snapshot");

    let mut restored =
        KeyManagementSnapshot::load(&path)
            .expect("load snapshot")
            .into_service()
            .expect("restore service");

    restored
        .register_key("key-c", [3_u8; 32], 250)
        .expect("register key C");

    restored
        .rotate_key("key-b", "key-c", 300, "second renewal")
        .expect("continue rotation");

    assert_eq!(restored.rotation_log().len(), 2);
    assert!(restored.registry().get_active_key("key-c").is_ok());

    assert_eq!(
        restored.registry().get_active_key("key-b"),
        Err(TrustedKeyError::RevokedKey)
    );

    fs::remove_file(path).expect("remove test snapshot");
}
