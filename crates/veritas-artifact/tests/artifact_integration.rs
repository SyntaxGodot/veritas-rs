
use veritas_artifact::{
    ArtifactFingerprint,
    fingerprint_artifact,
};

#[test]
fn identical_content_produces_identical_fingerprints() {
    let content = b"VERITAS-RS research artifact";

    let first = fingerprint_artifact(content);
    let second = fingerprint_artifact(content);

    assert_eq!(first, second);
}

#[test]
fn modified_content_produces_different_fingerprints() {
    let original = b"original model weights";
    let modified = b"modified model weights";

    let original_fingerprint = fingerprint_artifact(original);
    let modified_fingerprint = fingerprint_artifact(modified);

    assert_ne!(original_fingerprint, modified_fingerprint);
}

#[test]
fn empty_artifact_can_be_fingerprinted() {
    let fingerprint = fingerprint_artifact(b"");

    assert!(!fingerprint.to_string().is_empty());
}

#[test]
fn fingerprint_is_stable_for_repeated_calls() {
    let content = b"scientific experiment result";

    let fingerprints: Vec<ArtifactFingerprint> = (0..5)
        .map(|_| fingerprint_artifact(content))
        .collect();

    for fingerprint in &fingerprints[1..] {
        assert_eq!(&fingerprints[0], fingerprint);
    }
}

#[test]
fn one_byte_change_is_detected() {
    let first = b"artifact-A";
    let second = b"artifact-B";

    assert_ne!(
        fingerprint_artifact(first),
        fingerprint_artifact(second)
    );
}
