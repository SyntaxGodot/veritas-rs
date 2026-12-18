use veritas_core::anchor_policy_audit_retention::AnchorPolicyAuditRetentionPolicy;
use veritas_core::anchor_policy_audit_retention_evaluator::AnchorPolicyAuditRetentionEvaluator;
use veritas_core::anchor_policy_audit_retention_registry::AnchorPolicyAuditRetentionRegistry;
use veritas_core::anchor_policy_audit_retention_report::AnchorPolicyAuditRetentionReport;
use veritas_core::anchor_policy_audit_retention_report_export::AnchorPolicyAuditRetentionReportExport;
use veritas_core::anchor_policy_audit_retention_report_archive::{
    AnchorPolicyAuditRetentionReportArchive,
    RetentionReportArchiveError,
    RetentionReportArchiveMetadata,
};

fn create_export() -> AnchorPolicyAuditRetentionReportExport {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let policy = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        Some(5_000),
        true,
    )
    .expect("valid policy");

    registry
        .register("standard", policy)
        .expect("policy registration succeeds");

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-001",
        10_000,
        10_600,
        true,
    )
    .expect("evaluation succeeds");

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    AnchorPolicyAuditRetentionReportExport::create(
        report,
        30_000,
    )
    .expect("export creation succeeds")
}

fn create_metadata() -> RetentionReportArchiveMetadata {
    RetentionReportArchiveMetadata::new(
        "retention-archive-001",
        40_000,
        "VERITAS-RS",
        "Integration test archive",
    )
    .expect("metadata creation succeeds")
}

fn create_archive() -> AnchorPolicyAuditRetentionReportArchive {
    AnchorPolicyAuditRetentionReportArchive::create(
        create_metadata(),
        create_export(),
    )
    .expect("archive creation succeeds")
}

#[test]
fn creates_valid_archive() {
    let archive = create_archive();

    assert_eq!(archive.version(), 1);
    assert!(archive.validate().is_ok());
}

#[test]
fn preserves_archive_metadata() {
    let archive = create_archive();
    let metadata = archive.metadata();

    assert_eq!(metadata.archive_id(), "retention-archive-001");
    assert_eq!(metadata.created_at_unix_ms(), 40_000);
    assert_eq!(metadata.producer(), "VERITAS-RS");
    assert_eq!(metadata.description(), "Integration test archive");
}

#[test]
fn preserves_source_export() {
    let export = create_export();

    let archive = AnchorPolicyAuditRetentionReportArchive::create(
        create_metadata(),
        export.clone(),
    )
    .expect("archive creation succeeds");

    assert_eq!(archive.export(), &export);
}

#[test]
fn generates_archive_integrity_hash() {
    let archive = create_archive();

    assert_eq!(archive.archive_hash().len(), 64);
}

#[test]
fn json_round_trip_preserves_archive() {
    let archive = create_archive();

    let json = archive.to_json().expect("serialization succeeds");

    let restored =
        AnchorPolicyAuditRetentionReportArchive::from_json(&json)
            .expect("deserialization succeeds");

    assert_eq!(restored, archive);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_empty_archive_identifier() {
    let result = RetentionReportArchiveMetadata::new(
        " ",
        40_000,
        "VERITAS-RS",
        "Description",
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportArchiveError::InvalidMetadata
    );
}

#[test]
fn rejects_empty_producer() {
    let result = RetentionReportArchiveMetadata::new(
        "archive-001",
        40_000,
        " ",
        "Description",
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportArchiveError::InvalidMetadata
    );
}

#[test]
fn rejects_zero_creation_timestamp() {
    let result = RetentionReportArchiveMetadata::new(
        "archive-001",
        0,
        "VERITAS-RS",
        "Description",
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportArchiveError::InvalidTimestamp
    );
}

#[test]
fn rejects_modified_archive_metadata() {
    let archive = create_archive();

    let mut json: serde_json::Value =
        serde_json::from_str(
            &archive.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["metadata"]["producer"] = serde_json::json!("modified-producer");

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportArchive::from_json(&tampered_json)
            .unwrap_err(),
        RetentionReportArchiveError::IntegrityMismatch
    );
}

#[test]
fn rejects_modified_archive_hash() {
    let archive = create_archive();

    let mut json: serde_json::Value =
        serde_json::from_str(
            &archive.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["archive_hash"] = serde_json::json!("invalid-hash");

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        AnchorPolicyAuditRetentionReportArchive::from_json(&tampered_json)
            .unwrap_err(),
        RetentionReportArchiveError::IntegrityMismatch
    );
}

#[test]
fn rejects_invalid_json() {
    let result =
        AnchorPolicyAuditRetentionReportArchive::from_json("{ invalid");

    assert!(matches!(
        result,
        Err(RetentionReportArchiveError::Serialization(_))
    ));
}
