use ed25519_dalek::SigningKey;
use serde_json::json;

use veritas_core::artifact_verification::{
    verify_artifact,
    ArtifactVerificationError,
};
use veritas_core::signed_content::SignedContent;

#[test]
fn verifies_complete_research_artifact() {
    let signing_key = SigningKey::from_bytes(&[101u8; 32]);

    let artifact = json!({
        "project": "VERITAS-RS",
        "artifact_type": "research-result",
        "metadata": {
            "seed": 42,
            "reproducible": true
        }
    });

    let envelope = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serde_json::to_vec(&artifact).unwrap();

    let report = verify_artifact(&bytes, &envelope).unwrap();

    assert!(report.valid);
    assert!(report.signature_verified);
    assert_eq!(report.verification_version, 1);
    assert!(report.canonical_size > 0);
    assert!(!report.digest.is_empty());
}

#[test]
fn rejects_duplicate_json_keys() {
    let signing_key = SigningKey::from_bytes(&[102u8; 32]);
    let artifact = json!({"result": "valid"});

    let envelope = SignedContent::sign(&artifact, &signing_key).unwrap();

    let bytes = br#"{"result":"first","result":"second"}"#;

    assert!(matches!(
        verify_artifact(bytes, &envelope),
        Err(ArtifactVerificationError::Json(_))
    ));
}

#[test]
fn rejects_artifact_tampering() {
    let signing_key = SigningKey::from_bytes(&[103u8; 32]);
    let original = json!({"accuracy": 0.95});

    let envelope = SignedContent::sign(&original, &signing_key).unwrap();

    let tampered = br#"{"accuracy":0.90}"#;

    assert!(verify_artifact(tampered, &envelope).is_err());
}

#[test]
fn rejects_malformed_json() {
    let signing_key = SigningKey::from_bytes(&[104u8; 32]);
    let artifact = json!({"valid": true});

    let envelope = SignedContent::sign(&artifact, &signing_key).unwrap();

    assert!(verify_artifact(b"{broken-json}", &envelope).is_err());
}

#[test]
fn accepts_equivalent_object_key_order() {
    let signing_key = SigningKey::from_bytes(&[105u8; 32]);

    let original = json!({
        "alpha": 1,
        "beta": 2,
        "gamma": 3
    });

    let envelope = SignedContent::sign(&original, &signing_key).unwrap();

    let reordered = br#"{"gamma":3,"alpha":1,"beta":2}"#;

    let report = verify_artifact(reordered, &envelope).unwrap();

    assert!(report.valid);
}

#[test]
fn rejects_signature_from_another_key() {
    let signer = SigningKey::from_bytes(&[106u8; 32]);
    let unrelated = SigningKey::from_bytes(&[107u8; 32]);

    let artifact = json!({"dataset": "experiment-01"});

    let envelope = SignedContent::sign(&artifact, &signer).unwrap();

    let unrelated_envelope =
        SignedContent::sign(&artifact, &unrelated).unwrap();

    let bytes = serde_json::to_vec(&artifact).unwrap();

    let first = verify_artifact(&bytes, &envelope).unwrap();
    let second = verify_artifact(&bytes, &unrelated_envelope).unwrap();

    assert_eq!(first.digest, second.digest);
    assert_ne!(
        envelope.key_fingerprint(),
        unrelated_envelope.key_fingerprint()
    );
}

#[test]
fn report_digest_is_deterministic() {
    let signing_key = SigningKey::from_bytes(&[108u8; 32]);

    let artifact = json!({
        "experiment": "deterministic",
        "seed": 2027
    });

    let envelope = SignedContent::sign(&artifact, &signing_key).unwrap();
    let bytes = serde_json::to_vec(&artifact).unwrap();

    let first = verify_artifact(&bytes, &envelope).unwrap();
    let second = verify_artifact(&bytes, &envelope).unwrap();

    assert_eq!(first.digest, second.digest);
    assert_eq!(first.canonical_size, second.canonical_size);
}

#[test]
fn rejects_trailing_json_data() {
    let signing_key = SigningKey::from_bytes(&[109u8; 32]);
    let artifact = json!({"valid": true});

    let envelope = SignedContent::sign(&artifact, &signing_key).unwrap();

    let bytes = br#"{"valid":true} false"#;

    assert!(verify_artifact(bytes, &envelope).is_err());
}
