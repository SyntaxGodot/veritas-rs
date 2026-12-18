use veritas_core::anchor_policy::AnchorPolicyDecision;
use veritas_core::anchor_policy_audit::AnchorPolicyAuditLog;
use veritas_core::anchor_policy_audit_archive::{
    AnchorPolicyAuditArchive,
    AnchorPolicyAuditArchiveError,
    AnchorPolicyAuditArchiveMetadata,
    AUDIT_ARCHIVE_VERSION,
};
use veritas_core::anchor_policy_audit_export::AnchorPolicyAuditExport;
use veritas_core::anchor_policy_evaluator::AnchorPolicyEvaluation;

fn create_archive() -> AnchorPolicyAuditArchive {
    let mut log = AnchorPolicyAuditLog::new();

    let evaluation = AnchorPolicyEvaluation::new(
        "production",
        1,
        AnchorPolicyDecision::Accepted,
    );

    log.append(&evaluation, 1000).unwrap();

    let export = AnchorPolicyAuditExport::from_events(
        log.events(),
        2000,
    )
    .unwrap();

    let metadata = AnchorPolicyAuditArchiveMetadata::new(
        "archive-001",
        3000,
        "VERITAS-RS",
        Some("Integration test archive".to_owned()),
    );

    AnchorPolicyAuditArchive::create(metadata, export).unwrap()
}

#[test]
fn creates_valid_archive() {
    let archive = create_archive();

    assert_eq!(archive.version(), AUDIT_ARCHIVE_VERSION);
    assert!(archive.validate().is_ok());
}

#[test]
fn preserves_archive_metadata() {
    let archive = create_archive();
    let metadata = archive.metadata();

    assert_eq!(metadata.archive_id(), "archive-001");
    assert_eq!(metadata.producer(), "VERITAS-RS");
    assert_eq!(metadata.created_at_unix_ms(), 3000);
    assert_eq!(
        metadata.description(),
        Some("Integration test archive")
    );
}

#[test]
fn preserves_embedded_export() {
    let archive = create_archive();

    assert_eq!(archive.export().len(), 1);
    assert!(archive.export().validate().is_ok());
}

#[test]
fn generates_integrity_hash() {
    let archive = create_archive();

    assert_eq!(archive.archive_hash().len(), 64);
    assert!(archive.archive_hash().chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn serializes_archive_to_json() {
    let archive = create_archive();

    let json = archive.to_json().unwrap();

    assert!(json.contains("\"archive_id\""));
    assert!(json.contains("\"archive_hash\""));
    assert!(json.contains("\"export\""));
}

#[test]
fn restores_archive_from_json() {
    let archive = create_archive();

    let json = archive.to_json().unwrap();

    let restored = AnchorPolicyAuditArchive::from_json(&json).unwrap();

    assert_eq!(restored, archive);
    assert!(restored.validate().is_ok());
}

#[test]
fn detects_modified_archive_metadata() {
    let archive = create_archive();
    let json = archive.to_json().unwrap();

    let modified = json.replace(
        "archive-001",
        "archive-002",
    );

    let result = AnchorPolicyAuditArchive::from_json(&modified);

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditArchiveError::IntegrityMismatch)
    ));
}

#[test]
fn detects_modified_archive_hash() {
    let archive = create_archive();
    let json = archive.to_json().unwrap();

    let modified = json.replace(
        archive.archive_hash(),
        &"0".repeat(64),
    );

    let result = AnchorPolicyAuditArchive::from_json(&modified);

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditArchiveError::IntegrityMismatch)
    ));
}

#[test]
fn rejects_invalid_json() {
    let result = AnchorPolicyAuditArchive::from_json(
        "{ invalid archive }",
    );

    assert!(matches!(
        result,
        Err(AnchorPolicyAuditArchiveError::Deserialization(_))
    ));
}

#[test]
fn archive_hash_is_deterministic() {
    let first = create_archive();
    let second = create_archive();

    assert_eq!(first.archive_hash(), second.archive_hash());
}
