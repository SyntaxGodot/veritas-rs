use ed25519_dalek::SigningKey;
use serde_json::json;

use veritas_core::signed_content::SignedContent;
use veritas_core::signed_content_serialization::{
    deserialize_signed_content,
    inspect_envelope_version,
    serialize_signed_content,
    serialize_signed_content_pretty,
    EnvelopeSerializationError,
};

#[test]
fn serializes_and_restores_signed_research_artifact() {
    let signing_key = SigningKey::from_bytes(&[81u8; 32]);

    let artifact = json!({
        "name": "VERITAS-RS",
        "kind": "research-artifact",
        "metadata": {
            "revision": 1,
            "reproducible": true
        }
    });

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();

    let bytes = serialize_signed_content(&signed).unwrap();
    let restored = deserialize_signed_content(&bytes).unwrap();

    assert_eq!(signed, restored);
    assert!(restored.verify(&artifact).is_ok());
}

#[test]
fn pretty_json_round_trip_preserves_envelope() {
    let signing_key = SigningKey::from_bytes(&[82u8; 32]);
    let artifact = json!({"experiment": "baseline", "seed": 42});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();

    let bytes = serialize_signed_content_pretty(&signed).unwrap();
    let restored = deserialize_signed_content(&bytes).unwrap();

    assert_eq!(signed, restored);
    assert!(restored.verify(&artifact).is_ok());
}

#[test]
fn rejects_invalid_json() {
    let result = deserialize_signed_content(b"{invalid");

    assert!(matches!(
        result,
        Err(EnvelopeSerializationError::Deserialization(_))
    ));
}

#[test]
fn rejects_missing_envelope_fields() {
    let bytes = br#"{"version":1}"#;

    let result = deserialize_signed_content(bytes);

    assert!(matches!(
        result,
        Err(EnvelopeSerializationError::Deserialization(_))
    ));
}

#[test]
fn reports_envelope_version() {
    let signing_key = SigningKey::from_bytes(&[83u8; 32]);
    let artifact = json!({"value": 123});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serialize_signed_content(&signed).unwrap();

    assert_eq!(inspect_envelope_version(&bytes).unwrap(), 1);
}

#[test]
fn rejects_unsupported_version_during_deserialization() {
    let signing_key = SigningKey::from_bytes(&[84u8; 32]);
    let artifact = json!({"value": "test"});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serialize_signed_content(&signed).unwrap();

    let mut document: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap();

    document["version"] = json!(999);

    let modified_bytes = serde_json::to_vec(&document).unwrap();
    let result = deserialize_signed_content(&modified_bytes);

    assert_eq!(
        result,
        Err(EnvelopeSerializationError::UnsupportedVersion(999))
    );
}

#[test]
fn rejects_wrong_public_key_length() {
    let signing_key = SigningKey::from_bytes(&[85u8; 32]);
    let artifact = json!({"artifact": "test"});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serialize_signed_content(&signed).unwrap();

    let mut document: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap();

    document["public_key"] = json!([1, 2, 3]);

    let modified_bytes = serde_json::to_vec(&document).unwrap();
    let result = deserialize_signed_content(&modified_bytes);

    assert!(matches!(
        result,
        Err(EnvelopeSerializationError::InvalidStructure(_))
    ));
}

#[test]
fn rejects_wrong_signature_length() {
    let signing_key = SigningKey::from_bytes(&[86u8; 32]);
    let artifact = json!({"artifact": "test"});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serialize_signed_content(&signed).unwrap();

    let mut document: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap();

    document["signature"] = json!([1, 2, 3, 4]);

    let modified_bytes = serde_json::to_vec(&document).unwrap();
    let result = deserialize_signed_content(&modified_bytes);

    assert!(matches!(
        result,
        Err(EnvelopeSerializationError::InvalidStructure(_))
    ));
}

#[test]
fn detects_tampering_after_serialization() {
    let signing_key = SigningKey::from_bytes(&[87u8; 32]);
    let artifact = json!({"model": "classifier", "accuracy": 0.91});

    let signed = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serialize_signed_content(&signed).unwrap();

    let restored = deserialize_signed_content(&bytes).unwrap();

    let modified_artifact = json!({
        "model": "classifier",
        "accuracy": 0.92
    });

    assert!(restored.verify(&modified_artifact).is_err());
}
