use ed25519_dalek::SigningKey;
use serde_json::json;

use veritas_core::signed_content::{
    SignedContent,
    SignedContentError,
};

#[test]
fn signs_and_verifies_research_artifact() {
    let signing_key = SigningKey::from_bytes(&[61u8; 32]);

    let artifact = json!({
        "name": "VERITAS-RS",
        "type": "research-artifact",
        "version": 1,
        "metadata": {
            "reproducible": true,
            "seed": 42
        }
    });

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();

    assert!(signed.verify(&artifact).is_ok());
}

#[test]
fn rejects_content_tampering() {
    let signing_key = SigningKey::from_bytes(&[62u8; 32]);

    let original = json!({
        "experiment": "baseline",
        "accuracy": 0.95
    });

    let modified = json!({
        "experiment": "baseline",
        "accuracy": 0.99
    });

    let signed = SignedContent::sign(&original, &signing_key).unwrap();

    assert!(matches!(
        signed.verify(&modified),
        Err(SignedContentError::Digest(_))
    ));
}

#[test]
fn rejects_signature_tampering() {
    let signing_key = SigningKey::from_bytes(&[63u8; 32]);
    let artifact = json!({"artifact_id": "artifact-001"});

    let mut signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    signed.signature[10] ^= 0x80;

    assert!(signed.verify(&artifact).is_err());
}

#[test]
fn rejects_public_key_tampering() {
    let signing_key = SigningKey::from_bytes(&[64u8; 32]);
    let artifact = json!({"dataset": "training-data"});

    let mut signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    signed.public_key[5] ^= 0x40;

    assert!(signed.verify(&artifact).is_err());
}

#[test]
fn rejects_fingerprint_tampering() {
    let signing_key = SigningKey::from_bytes(&[65u8; 32]);
    let artifact = json!({"model": "classifier"});

    let mut signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let original = signed.key_fingerprint.clone();

    let replacement_key = SigningKey::from_bytes(&[66u8; 32]);
    let replacement = SignedContent::sign(&artifact, &replacement_key).unwrap();

    signed.key_fingerprint = replacement.key_fingerprint().clone();

    assert_ne!(signed.key_fingerprint, original);
    assert!(signed.verify(&artifact).is_err());
}

#[test]
fn survives_json_serialization_round_trip() {
    let signing_key = SigningKey::from_bytes(&[67u8; 32]);

    let artifact = json!({
        "publication": "VERITAS-RS",
        "metadata": {
            "authors": ["researcher"],
            "revision": 3
        }
    });

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();

    let serialized = serde_json::to_vec(&signed).unwrap();
    let restored: SignedContent = serde_json::from_slice(&serialized).unwrap();

    assert_eq!(signed, restored);
    assert!(restored.verify(&artifact).is_ok());
}

#[test]
fn rejects_unsupported_envelope_version() {
    let signing_key = SigningKey::from_bytes(&[68u8; 32]);
    let artifact = json!({"version": 1});

    let mut signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    signed.version = 500;

    assert_eq!(
        signed.verify(&artifact),
        Err(SignedContentError::UnsupportedVersion(500))
    );
}

#[test]
fn canonical_object_key_order_does_not_break_verification() {
    let signing_key = SigningKey::from_bytes(&[69u8; 32]);

    let first = json!({
        "alpha": 1,
        "beta": 2,
        "gamma": 3
    });

    let second = json!({
        "gamma": 3,
        "alpha": 1,
        "beta": 2
    });

    let signed = SignedContent::sign(&first, &signing_key).unwrap();

    assert!(signed.verify(&second).is_ok());
}

#[test]
fn different_signing_keys_produce_different_fingerprints() {
    let first_key = SigningKey::from_bytes(&[70u8; 32]);
    let second_key = SigningKey::from_bytes(&[71u8; 32]);
    let artifact = json!({"value": "same-content"});

    let first = SignedContent::sign(&artifact, &first_key).unwrap();
    let second = SignedContent::sign(&artifact, &second_key).unwrap();

    assert_ne!(
        first.key_fingerprint(),
        second.key_fingerprint()
    );
}
