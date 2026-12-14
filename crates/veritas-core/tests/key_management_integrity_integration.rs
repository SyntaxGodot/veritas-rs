use veritas_core::{
    KeyManagementService,
    KeyManagementSnapshot,
    KeyRotationLog,
    SnapshotIntegrity,
    SnapshotIntegrityError,
    TrustedKeyRegistry,
    SNAPSHOT_INTEGRITY_VERSION,
};

fn create_snapshot() -> KeyManagementSnapshot {
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register("key-a", [1_u8; 32], 100)
        .expect("register key A");

    registry
        .register("key-b", [2_u8; 32], 100)
        .expect("register key B");

    let service = KeyManagementService::new(
        registry,
        KeyRotationLog::new(),
    );

    KeyManagementSnapshot::from_service(&service)
}

#[test]
fn calculates_and_verifies_snapshot_integrity() {
    let snapshot = create_snapshot();

    let integrity =
        SnapshotIntegrity::calculate(&snapshot).expect("calculate digest");

    assert_eq!(
        integrity.schema_version,
        SNAPSHOT_INTEGRITY_VERSION
    );

    assert_eq!(integrity.digest.len(), 64);
    assert!(integrity.verify(&snapshot).is_ok());
}

#[test]
fn detects_modified_snapshot_contents() {
    let original = create_snapshot();

    let integrity =
        SnapshotIntegrity::calculate(&original).expect("calculate digest");

    let mut modified = original.clone();

    modified.registry
        .register("key-c", [3_u8; 32], 200)
        .expect("register additional key");

    assert_eq!(
        integrity.verify(&modified),
        Err(SnapshotIntegrityError::DigestMismatch)
    );
}

#[test]
fn rejects_unsupported_integrity_version() {
    let snapshot = create_snapshot();

    let mut integrity =
        SnapshotIntegrity::calculate(&snapshot).expect("calculate digest");

    integrity.schema_version = SNAPSHOT_INTEGRITY_VERSION + 1;

    assert_eq!(
        integrity.verify(&snapshot),
        Err(SnapshotIntegrityError::UnsupportedVersion(
            SNAPSHOT_INTEGRITY_VERSION + 1
        ))
    );
}

#[test]
fn rejects_malformed_digest() {
    let snapshot = create_snapshot();

    let integrity = SnapshotIntegrity {
        schema_version: SNAPSHOT_INTEGRITY_VERSION,
        digest: "not-a-valid-digest".to_owned(),
    };

    assert_eq!(
        integrity.verify(&snapshot),
        Err(SnapshotIntegrityError::InvalidDigest)
    );
}

#[test]
fn identical_snapshots_produce_identical_digests() {
    let snapshot = create_snapshot();

    let first =
        SnapshotIntegrity::calculate(&snapshot).expect("first digest");

    let second =
        SnapshotIntegrity::calculate(&snapshot).expect("second digest");

    assert_eq!(first.digest, second.digest);
}
