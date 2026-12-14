use ed25519_dalek::SigningKey;

use veritas_core::{
    AuthenticatedSnapshot,
    AuthenticatedSnapshotError,
    KeyManagementService,
    KeyManagementSnapshot,
    KeyRotationLog,
    TrustedKeyRegistry,
    AUTHENTICATED_SNAPSHOT_VERSION,
};

fn create_snapshot() -> KeyManagementSnapshot {
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register("key-a", [1_u8; 32], 100)
        .expect("register key A");

    registry
        .register("key-b", [2_u8; 32], 100)
        .expect("register key B");

    let service =
        KeyManagementService::new(registry, KeyRotationLog::new());

    KeyManagementSnapshot::from_service(&service)
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

#[test]
fn signs_and_verifies_snapshot() {
    let key = signing_key(42);
    let public_key = key.verifying_key().to_bytes();

    let envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &key.to_bytes(),
    )
    .expect("sign snapshot");

    assert_eq!(
        envelope.schema_version,
        AUTHENTICATED_SNAPSHOT_VERSION
    );

    envelope
        .verify(&public_key, "research-authority")
        .expect("verify signature");
}

#[test]
fn rejects_modified_snapshot() {
    let key = signing_key(42);
    let public_key = key.verifying_key().to_bytes();

    let mut envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &key.to_bytes(),
    )
    .expect("sign snapshot");

    envelope.snapshot.registry
        .register("extra-key", [3_u8; 32], 200)
        .expect("modify snapshot");

    assert_eq!(
        envelope.verify(&public_key, "research-authority"),
        Err(AuthenticatedSnapshotError::SignatureVerificationFailed)
    );
}

#[test]
fn rejects_unexpected_signer_identity() {
    let key = signing_key(42);
    let public_key = key.verifying_key().to_bytes();

    let envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &key.to_bytes(),
    )
    .expect("sign snapshot");

    assert_eq!(
        envelope.verify(&public_key, "another-authority"),
        Err(AuthenticatedSnapshotError::InvalidSignerId)
    );
}

#[test]
fn rejects_wrong_public_key() {
    let signer = signing_key(42);
    let other_key = signing_key(99);

    let envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &signer.to_bytes(),
    )
    .expect("sign snapshot");

    assert_eq!(
        envelope.verify(
            &other_key.verifying_key().to_bytes(),
            "research-authority",
        ),
        Err(AuthenticatedSnapshotError::SignatureVerificationFailed)
    );
}

#[test]
fn rejects_invalid_signature_length() {
    let key = signing_key(42);
    let public_key = key.verifying_key().to_bytes();

    let mut envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &key.to_bytes(),
    )
    .expect("sign snapshot");

    envelope.signature.pop();

    assert_eq!(
        envelope.verify(&public_key, "research-authority"),
        Err(AuthenticatedSnapshotError::InvalidSignatureLength)
    );
}

#[test]
fn rejects_unsupported_envelope_version() {
    let key = signing_key(42);
    let public_key = key.verifying_key().to_bytes();

    let mut envelope = AuthenticatedSnapshot::sign(
        create_snapshot(),
        "research-authority",
        &key.to_bytes(),
    )
    .expect("sign snapshot");

    envelope.schema_version += 1;

    assert_eq!(
        envelope.verify(&public_key, "research-authority"),
        Err(AuthenticatedSnapshotError::UnsupportedVersion(
            AUTHENTICATED_SNAPSHOT_VERSION + 1
        ))
    );
}
