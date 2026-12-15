use ed25519_dalek::{Signer, SigningKey};
use veritas_cli::archive_signature_envelope::{
    ArchiveDigest,
    ArchiveDigestAlgorithm,
    ArchiveSignatureAlgorithm,
    ArchiveSignatureEnvelope,
};
use veritas_cli::archive_signature_verification::{
    signature_message,
    ArchiveSignatureVerificationStatus,
    ArchiveSignatureVerifier,
};

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn signed_envelope(
    archive: &[u8],
) -> (ArchiveSignatureEnvelope, SigningKey) {
    let key = signing_key();

    let digest = ArchiveDigest::new(
        ArchiveDigestAlgorithm::Sha256,
        ArchiveSignatureVerifier::compute_digest(
            ArchiveDigestAlgorithm::Sha256,
            archive,
        ),
    )
    .expect("digest should be valid");

    let mut envelope = ArchiveSignatureEnvelope::new(
        "integration-archive-001".to_owned(),
        "integration-key-001".to_owned(),
        ArchiveSignatureAlgorithm::Ed25519,
        digest,
        vec![0u8; 64],
        1_800_000_000,
    )
    .expect("envelope should be valid");

    let message = signature_message(&envelope);
    envelope.signature = key.sign(&message).to_bytes().to_vec();

    (envelope, key)
}

#[test]
fn verifies_a_complete_signed_archive() {
    let archive = b"VERITAS-RS integration archive";
    let (envelope, key) = signed_envelope(archive);

    let report = ArchiveSignatureVerifier::verify(
        &envelope,
        archive,
        key.verifying_key().as_bytes(),
    )
    .expect("verification should execute");

    assert_eq!(
        report.status,
        ArchiveSignatureVerificationStatus::Valid
    );
    assert!(report.is_valid());
    assert_eq!(report.archive_id, "integration-archive-001");
    assert_eq!(report.key_id, "integration-key-001");
}

#[test]
fn rejects_archive_content_modification() {
    let archive = b"original archive contents";
    let (envelope, key) = signed_envelope(archive);

    let report = ArchiveSignatureVerifier::verify(
        &envelope,
        b"modified archive contents",
        key.verifying_key().as_bytes(),
    )
    .expect("verification should execute");

    assert_eq!(
        report.status,
        ArchiveSignatureVerificationStatus::DigestMismatch
    );
    assert!(!report.is_valid());
}

#[test]
fn rejects_signature_modification() {
    let archive = b"archive contents";
    let (mut envelope, key) = signed_envelope(archive);

    envelope.signature[10] ^= 0x80;

    let report = ArchiveSignatureVerifier::verify(
        &envelope,
        archive,
        key.verifying_key().as_bytes(),
    )
    .expect("verification should execute");

    assert_eq!(
        report.status,
        ArchiveSignatureVerificationStatus::SignatureMismatch
    );
}

#[test]
fn rejects_a_different_signing_key() {
    let archive = b"archive contents";
    let (envelope, _) = signed_envelope(archive);

    let unrelated_key = SigningKey::from_bytes(&[99u8; 32]);

    let report = ArchiveSignatureVerifier::verify(
        &envelope,
        archive,
        unrelated_key.verifying_key().as_bytes(),
    )
    .expect("verification should execute");

    assert_eq!(
        report.status,
        ArchiveSignatureVerificationStatus::SignatureMismatch
    );
}

#[test]
fn reports_the_recomputed_digest() {
    let archive = b"digest reporting integration test";
    let (envelope, key) = signed_envelope(archive);

    let report = ArchiveSignatureVerifier::verify(
        &envelope,
        archive,
        key.verifying_key().as_bytes(),
    )
    .expect("verification should execute");

    let expected = ArchiveSignatureVerifier::compute_digest(
        ArchiveDigestAlgorithm::Sha256,
        archive,
    );

    let expected_hex: String = expected
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    assert_eq!(report.actual_digest_hex, expected_hex);
    assert_eq!(report.expected_digest_hex, expected_hex);
}

#[test]
fn rejects_unsupported_ecdsa_verification() {
    let archive = b"unsupported algorithm test";

    let digest = ArchiveDigest::new(
        ArchiveDigestAlgorithm::Sha256,
        ArchiveSignatureVerifier::compute_digest(
            ArchiveDigestAlgorithm::Sha256,
            archive,
        ),
    )
    .expect("digest should be valid");

    let envelope = ArchiveSignatureEnvelope::new(
        "ecdsa-archive".to_owned(),
        "ecdsa-key".to_owned(),
        ArchiveSignatureAlgorithm::EcdsaP256Sha256,
        digest,
        vec![0u8; 64],
        1_800_000_000,
    )
    .expect("envelope should be structurally valid");

    let key = signing_key();

    let result = ArchiveSignatureVerifier::verify(
        &envelope,
        archive,
        key.verifying_key().as_bytes(),
    );

    assert!(result.is_err());
}
