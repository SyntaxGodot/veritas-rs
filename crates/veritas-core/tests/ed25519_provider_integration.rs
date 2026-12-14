use veritas_core::{
    CheckpointSigner,
    CheckpointVerifier,
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
};

fn create_signer(
    signer_id: &str,
    secret: [u8; 32],
) -> Ed25519CheckpointSigner {
    Ed25519CheckpointSigner::from_secret_bytes(signer_id, secret)
        .expect("signer creation should succeed")
}

#[test]
fn trusted_signer_can_sign_and_verify_payload() {
    let signer = create_signer("integration-key-01", [11_u8; 32]);
    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(signer.signer_id(), signer.public_key_bytes())
        .expect("public key registration");

    let payload = b"VERITAS-RS integration checkpoint";
    let signature = signer.sign(payload).expect("signature creation");

    assert!(
        verifier
            .verify(signer.signer_id(), payload, &signature)
            .expect("verification operation")
    );
}

#[test]
fn modified_payload_is_rejected() {
    let signer = create_signer("integration-key-02", [12_u8; 32]);
    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(signer.signer_id(), signer.public_key_bytes())
        .expect("public key registration");

    let signature = signer
        .sign(b"original checkpoint")
        .expect("signature creation");

    let result = verifier
        .verify(
            signer.signer_id(),
            b"modified checkpoint",
            &signature,
        )
        .expect("verification operation");

    assert!(!result);
}

#[test]
fn unknown_signer_is_rejected() {
    let signer = create_signer("integration-key-03", [13_u8; 32]);
    let signature = signer
        .sign(b"checkpoint")
        .expect("signature creation");

    let verifier = Ed25519CheckpointVerifier::new();

    assert!(
        verifier
            .verify(signer.signer_id(), b"checkpoint", &signature)
            .is_err()
    );
}

#[test]
fn malformed_signature_is_rejected() {
    let signer = create_signer("integration-key-04", [14_u8; 32]);
    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(signer.signer_id(), signer.public_key_bytes())
        .expect("public key registration");

    assert!(
        verifier
            .verify(signer.signer_id(), b"checkpoint", &[1, 2, 3])
            .is_err()
    );
}

#[test]
fn signer_identifiers_are_isolated() {
    let signer_a = create_signer("key-a", [21_u8; 32]);
    let signer_b = create_signer("key-b", [22_u8; 32]);

    let mut verifier = Ed25519CheckpointVerifier::new();

    verifier
        .register_key(signer_a.signer_id(), signer_a.public_key_bytes())
        .expect("register key A");

    verifier
        .register_key(signer_b.signer_id(), signer_b.public_key_bytes())
        .expect("register key B");

    let signature_a = signer_a
        .sign(b"shared payload")
        .expect("sign with key A");

    assert!(
        verifier
            .verify("key-b", b"shared payload", &signature_a)
            .is_err()
    );
}
