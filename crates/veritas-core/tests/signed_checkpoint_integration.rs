use veritas_core::{
    CheckpointSigner,
    CheckpointVerifier,
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
    EventChain,
    EventCheckpoint,
    PipelineEvent,
    PipelineEventKind,
    SignedEventCheckpoint,
    VerificationStatus,
};

fn create_chain() -> EventChain {
    let mut chain = EventChain::new();

    let event = PipelineEvent::new(
        "signed-checkpoint-test",
        0,
        1000,
        PipelineEventKind::PipelineCompleted {
            status: VerificationStatus::Passed,
        },
    );

    chain.append(event).expect("append event");
    chain
}

#[test]
fn complete_checkpoint_signing_workflow() {
    let chain = create_chain();

    let checkpoint = EventCheckpoint::from_chain(&chain)
        .expect("create checkpoint");

    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "integration-signing-key",
        [31_u8; 32],
    )
    .expect("create signer");

    let signed = SignedEventCheckpoint::create(
        checkpoint,
        &signer,
    )
    .expect("sign checkpoint");

    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(
            signer.signer_id(),
            signer.public_key_bytes(),
        )
        .expect("register trusted key");

    assert!(signed.verify(&verifier).is_ok());
}

#[test]
fn signed_checkpoint_rejects_untrusted_signer() {
    let chain = create_chain();

    let checkpoint = EventCheckpoint::from_chain(&chain)
        .expect("create checkpoint");

    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "untrusted-key",
        [32_u8; 32],
    )
    .expect("create signer");

    let signed = SignedEventCheckpoint::create(
        checkpoint,
        &signer,
    )
    .expect("sign checkpoint");

    let verifier = Ed25519CheckpointVerifier::new();

    assert!(signed.verify(&verifier).is_err());
}

#[test]
fn signed_checkpoint_rejects_modified_metadata() {
    let chain = create_chain();

    let checkpoint = EventCheckpoint::from_chain(&chain)
        .expect("create checkpoint");

    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "metadata-test-key",
        [33_u8; 32],
    )
    .expect("create signer");

    let mut signed = SignedEventCheckpoint::create(
        checkpoint,
        &signer,
    )
    .expect("sign checkpoint");

    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(
            signer.signer_id(),
            signer.public_key_bytes(),
        )
        .expect("register trusted key");

    signed.checkpoint.experiment_id =
        "tampered-experiment".to_owned();

    assert!(signed.verify(&verifier).is_err());
}

#[test]
fn signed_checkpoint_rejects_modified_signature() {
    let chain = create_chain();

    let checkpoint = EventCheckpoint::from_chain(&chain)
        .expect("create checkpoint");

    let signer = Ed25519CheckpointSigner::from_secret_bytes(
        "signature-test-key",
        [34_u8; 32],
    )
    .expect("create signer");

    let mut signed = SignedEventCheckpoint::create(
        checkpoint,
        &signer,
    )
    .expect("sign checkpoint");

    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(
            signer.signer_id(),
            signer.public_key_bytes(),
        )
        .expect("register trusted key");

    signed.signature[0] ^= 0x01;

    assert!(signed.verify(&verifier).is_err());
}
