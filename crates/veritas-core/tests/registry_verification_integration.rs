use veritas_core::{
    CheckpointSigner,
    Ed25519CheckpointSigner,
    RegistryCheckpointVerifier,
    RegistryVerificationError,
    TrustedKeyError,
    TrustedKeyRegistry,
};

fn create_signer() -> Ed25519CheckpointSigner {
    Ed25519CheckpointSigner::from_secret_bytes(
        "registry-test-key",
        [51_u8; 32],
    )
    .expect("create signer")
}

#[test]
fn active_key_verifies_signature() {
    let signer = create_signer();
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register key");

    let signature = signer
        .sign(b"checkpoint payload")
        .expect("sign payload");

    let verifier = RegistryCheckpointVerifier::new(&registry);

    assert!(
        verifier
            .verify_signature(
                signer.signer_id(),
                b"checkpoint payload",
                &signature,
            )
            .is_ok()
    );
}

#[test]
fn revoked_key_is_rejected() {
    let signer = create_signer();
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register key");

    registry
        .revoke(signer.signer_id(), 200)
        .expect("revoke key");

    let signature = signer
        .sign(b"checkpoint payload")
        .expect("sign payload");

    let verifier = RegistryCheckpointVerifier::new(&registry);

    assert_eq!(
        verifier.verify_signature(
            signer.signer_id(),
            b"checkpoint payload",
            &signature,
        ),
        Err(RegistryVerificationError::UntrustedKey(
            TrustedKeyError::RevokedKey
        ))
    );
}

#[test]
fn unknown_key_is_rejected() {
    let signer = create_signer();
    let registry = TrustedKeyRegistry::new();

    let signature = signer
        .sign(b"checkpoint payload")
        .expect("sign payload");

    let verifier = RegistryCheckpointVerifier::new(&registry);

    assert_eq!(
        verifier.verify_signature(
            signer.signer_id(),
            b"checkpoint payload",
            &signature,
        ),
        Err(RegistryVerificationError::UntrustedKey(
            TrustedKeyError::UnknownSigner
        ))
    );
}

#[test]
fn modified_payload_is_rejected() {
    let signer = create_signer();
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register key");

    let signature = signer
        .sign(b"original payload")
        .expect("sign payload");

    let verifier = RegistryCheckpointVerifier::new(&registry);

    assert_eq!(
        verifier.verify_signature(
            signer.signer_id(),
            b"modified payload",
            &signature,
        ),
        Err(RegistryVerificationError::InvalidSignature)
    );
}

#[test]
fn malformed_signature_is_rejected() {
    let signer = create_signer();
    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register key");

    let verifier = RegistryCheckpointVerifier::new(&registry);

    assert!(
        verifier
            .verify_signature(
                signer.signer_id(),
                b"checkpoint payload",
                &[1, 2, 3],
            )
            .is_err()
    );
}
