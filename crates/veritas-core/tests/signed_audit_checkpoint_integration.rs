use ed25519_dalek::SigningKey;
use veritas_core::audit_chain::AuditChain;
use veritas_core::audit_checkpoint::AuditCheckpoint;
use veritas_core::key_fingerprint::{
    fingerprint_public_key,
    KeyAlgorithm,
};
use veritas_core::signed_audit_checkpoint::{
    SignedAuditCheckpoint,
    SignedCheckpointError,
};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn create_signed_checkpoint(seed: u8) -> SignedAuditCheckpoint {
    let chain = AuditChain::new();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    SignedAuditCheckpoint::sign(checkpoint, &signing_key(seed)).unwrap()
}

fn fingerprint_for(key: &SigningKey) -> veritas_core::key_fingerprint::KeyFingerprint {
    fingerprint_public_key(
        KeyAlgorithm::Ed25519,
        &key.verifying_key().to_bytes(),
    )
    .unwrap()
}

#[test]
fn signs_and_verifies_checkpoint_end_to_end() {
    let signed = create_signed_checkpoint(21);

    assert!(signed.verify().is_ok());
    assert_eq!(signed.version(), 1);
}

#[test]
fn verifies_expected_signer_identity() {
    let key = signing_key(22);
    let chain = AuditChain::new();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();

    let signed =
        SignedAuditCheckpoint::sign(checkpoint, &key).unwrap();

    let expected = fingerprint_for(&key);

    assert!(signed.verify_expected_signer(&expected).is_ok());
}

#[test]
fn rejects_unexpected_signer_identity() {
    let signed = create_signed_checkpoint(23);
    let unexpected = fingerprint_for(&signing_key(24));

    assert_eq!(
        signed.verify_expected_signer(&unexpected),
        Err(SignedCheckpointError::InvalidFingerprint)
    );
}

#[test]
fn rejects_modified_signature() {
    let signed = create_signed_checkpoint(25);

    let mut value = serde_json::to_value(&signed).unwrap();
    value["signature"] = serde_json::json!(vec![0_u8; 64]);

    let altered: SignedAuditCheckpoint =
        serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.verify(),
        Err(SignedCheckpointError::InvalidSignature)
    );
}

#[test]
fn rejects_invalid_signature_length() {
    let signed = create_signed_checkpoint(26);

    let mut value = serde_json::to_value(&signed).unwrap();
    value["signature"] = serde_json::json!(vec![1_u8; 12]);

    let altered: SignedAuditCheckpoint =
        serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.verify(),
        Err(SignedCheckpointError::InvalidSignatureLength)
    );
}

#[test]
fn rejects_modified_checkpoint_contents() {
    let signed = create_signed_checkpoint(27);

    let mut value = serde_json::to_value(&signed).unwrap();
    value["checkpoint"]["entry_count"] = serde_json::json!(42);

    let altered: SignedAuditCheckpoint =
        serde_json::from_value(value).unwrap();

    assert!(altered.verify().is_err());
}

#[test]
fn rejects_modified_signer_fingerprint() {
    let signed = create_signed_checkpoint(28);

    let mut value = serde_json::to_value(&signed).unwrap();
    value["signer_fingerprint"] =
        serde_json::to_value(fingerprint_for(&signing_key(29))).unwrap();

    let altered: SignedAuditCheckpoint =
        serde_json::from_value(value).unwrap();

    assert_eq!(
        altered.verify(),
        Err(SignedCheckpointError::InvalidFingerprint)
    );
}

#[test]
fn rejects_modified_public_key() {
    let signed = create_signed_checkpoint(30);

    let mut value = serde_json::to_value(&signed).unwrap();
    value["signer_public_key"] =
        serde_json::json!(signing_key(31).verifying_key().to_bytes().to_vec());

    let altered: SignedAuditCheckpoint =
        serde_json::from_value(value).unwrap();

    assert!(altered.verify().is_err());
}

#[test]
fn preserves_signed_checkpoint_through_json_round_trip() {
    let signed = create_signed_checkpoint(32);

    let encoded = serde_json::to_vec(&signed).unwrap();
    let decoded: SignedAuditCheckpoint =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded, signed);
    assert!(decoded.verify().is_ok());
}

#[test]
fn signature_is_deterministic_for_same_key_and_checkpoint() {
    let key = signing_key(33);
    let checkpoint =
        AuditCheckpoint::create(&AuditChain::new()).unwrap();

    let first =
        SignedAuditCheckpoint::sign(checkpoint.clone(), &key).unwrap();

    let second =
        SignedAuditCheckpoint::sign(checkpoint, &key).unwrap();

    assert_eq!(first.signature(), second.signature());
    assert_eq!(first.signer_fingerprint(), second.signer_fingerprint());
}

#[test]
fn different_signers_produce_different_signatures() {
    let checkpoint =
        AuditCheckpoint::create(&AuditChain::new()).unwrap();

    let first =
        SignedAuditCheckpoint::sign(checkpoint.clone(), &signing_key(34))
            .unwrap();

    let second =
        SignedAuditCheckpoint::sign(checkpoint, &signing_key(35))
            .unwrap();

    assert_ne!(first.signature(), second.signature());
    assert_ne!(
        first.signer_fingerprint(),
        second.signer_fingerprint()
    );
}
