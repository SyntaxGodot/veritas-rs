use serde_json::json;
use veritas_core::canonicalization::canonicalize;
use veritas_core::content_digest::{
    digest_canonical,
    verify_canonical_digest,
    ContentDigest,
    DigestError,
};

#[test]
fn digest_is_stable_for_identical_content() {
    let value = json!({
        "artifact": "veritas-rs",
        "version": 1
    });

    let canonical = canonicalize(&value).unwrap();

    let first = digest_canonical(&canonical);
    let second = digest_canonical(&canonical);

    assert_eq!(first, second);
}

#[test]
fn digest_changes_when_content_changes() {
    let first = canonicalize(&json!({"value": 10})).unwrap();
    let second = canonicalize(&json!({"value": 11})).unwrap();

    assert_ne!(
        digest_canonical(&first),
        digest_canonical(&second)
    );
}

#[test]
fn object_insertion_order_does_not_change_digest() {
    let first = canonicalize(
        &json!({"z": 3, "a": 1, "b": 2})
    ).unwrap();

    let second = canonicalize(
        &json!({"b": 2, "z": 3, "a": 1})
    ).unwrap();

    assert_eq!(
        digest_canonical(&first),
        digest_canonical(&second)
    );
}

#[test]
fn digest_identifier_contains_algorithm_and_version() {
    let canonical = canonicalize(&json!({"id": "artifact-1"})).unwrap();
    let digest = digest_canonical(&canonical);

    assert!(digest.identifier().starts_with("v1:blake3:"));
    assert_eq!(digest.algorithm(), "blake3");
    assert_eq!(digest.version(), 1);
}

#[test]
fn digest_identifier_round_trips() {
    let canonical = canonicalize(&json!({"payload": "research"})).unwrap();
    let original = digest_canonical(&canonical);

    let encoded = original.identifier();
    let decoded = ContentDigest::parse(&encoded).unwrap();

    assert_eq!(original, decoded);
}

#[test]
fn malformed_hexadecimal_is_rejected() {
    let identifier = format!("v1:blake3:{}", "g".repeat(64));

    assert_eq!(
        ContentDigest::parse(&identifier),
        Err(DigestError::InvalidEncoding)
    );
}

#[test]
fn truncated_digest_is_rejected() {
    assert_eq!(
        ContentDigest::parse("v1:blake3:abcd"),
        Err(DigestError::InvalidLength)
    );
}

#[test]
fn unknown_algorithm_is_rejected() {
    let identifier = format!("v1:sha256:{}", "0".repeat(64));

    assert_eq!(
        ContentDigest::parse(&identifier),
        Err(DigestError::InvalidEncoding)
    );
}

#[test]
fn additional_identifier_fields_are_rejected() {
    let identifier = format!(
        "v1:blake3:{}:unexpected",
        "0".repeat(64)
    );

    assert_eq!(
        ContentDigest::parse(&identifier),
        Err(DigestError::InvalidEncoding)
    );
}

#[test]
fn digest_verification_detects_tampering() {
    let original = canonicalize(
        &json!({"dataset": "original"})
    ).unwrap();

    let modified = canonicalize(
        &json!({"dataset": "modified"})
    ).unwrap();

    let expected = digest_canonical(&original);

    assert!(verify_canonical_digest(&original, &expected));
    assert!(!verify_canonical_digest(&modified, &expected));
}

#[test]
fn parsed_digest_verifies_original_content() {
    let canonical = canonicalize(
        &json!({"experiment": "exp-001"})
    ).unwrap();

    let original_digest = digest_canonical(&canonical);
    let parsed = ContentDigest::parse(
        &original_digest.identifier()
    ).unwrap();

    assert!(verify_canonical_digest(&canonical, &parsed));
}

#[test]
fn digest_output_has_expected_length() {
    let canonical = canonicalize(&json!({"test": true})).unwrap();
    let digest = digest_canonical(&canonical);

    assert_eq!(digest.as_bytes().len(), 32);
    assert_eq!(digest.to_hex().len(), 64);
}
