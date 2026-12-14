use veritas_core::{
    verify_signed_checkpoint,
    CheckpointSigner,
    Ed25519CheckpointSigner,
    EventChain,
    EventCheckpoint,
    PipelineEvent,
    PipelineEventKind,
    SignedEventCheckpoint,
    TrustedKeyRegistry,
    VerificationStatus,
    CheckpointVerificationError,
    RegistryVerificationError,
    TrustedKeyError,
};

fn create_signed_checkpoint(
    signer: &Ed25519CheckpointSigner,
) -> SignedEventCheckpoint {
    let mut chain = EventChain::new();

    let event = PipelineEvent::new(
        "verification-api-experiment",
        0,
        5000,
        PipelineEventKind::PipelineCompleted {
            status: VerificationStatus::Passed,
        },
    );

    chain.append(event).expect("append event");

    let checkpoint = EventCheckpoint::from_chain(&chain)
        .expect("create checkpoint");

    SignedEventCheckpoint::create(checkpoint, signer)
        .expect("sign checkpoint")
}

#[test]
fn verifies_valid_signed_checkpoint() {
    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "verification-api-key",
        [61_u8; 32],
    )
    .expect("create signer");

    let signed = create_signed_checkpoint(&signer);

    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register trusted key");

    let report = verify_signed_checkpoint(&signed, &registry)
        .expect("verify checkpoint");

    assert_eq!(
        report.experiment_id,
        "verification-api-experiment"
    );
    assert_eq!(report.signer_id, "verification-api-key");
    assert_eq!(report.event_count, 1);
    assert_eq!(report.last_sequence, 0);
    assert!(report.signature_verified);
}

#[test]
fn rejects_unknown_signer() {
    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "unknown-verification-key",
        [62_u8; 32],
    )
    .expect("create signer");

    let signed = create_signed_checkpoint(&signer);
    let registry = TrustedKeyRegistry::new();

    assert!(matches!(
        verify_signed_checkpoint(&signed, &registry),
        Err(CheckpointVerificationError::SignatureVerification(
            RegistryVerificationError::UntrustedKey(
                TrustedKeyError::UnknownSigner
            )
        ))
    ));
}

#[test]
fn rejects_revoked_signer() {
    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "revoked-verification-key",
        [63_u8; 32],
    )
    .expect("create signer");

    let signed = create_signed_checkpoint(&signer);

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

    assert!(matches!(
        verify_signed_checkpoint(&signed, &registry),
        Err(CheckpointVerificationError::SignatureVerification(
            RegistryVerificationError::UntrustedKey(
                TrustedKeyError::RevokedKey
            )
        ))
    ));
}

#[test]
fn rejects_modified_checkpoint() {
    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "tamper-verification-key",
        [64_u8; 32],
    )
    .expect("create signer");

    let mut signed = create_signed_checkpoint(&signer);

    let mut registry = TrustedKeyRegistry::new();

    registry
        .register(
            signer.signer_id(),
            signer.public_key_bytes(),
            100,
        )
        .expect("register key");

    signed.checkpoint.experiment_id =
        "modified-experiment".to_owned();

    assert!(
        verify_signed_checkpoint(&signed, &registry).is_err()
    );
}
