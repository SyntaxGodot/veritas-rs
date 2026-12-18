use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionPolicy,
};
use veritas_core::anchor_policy_audit_retention_evaluator::{
    AnchorPolicyAuditRetentionEvaluator,
    RetentionEvaluationRecord,
};
use veritas_core::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
};
use veritas_core::anchor_policy_audit_retention_report::{
    AnchorPolicyAuditRetentionReport,
    RetentionReportError,
};

fn create_record(
    registry: &AnchorPolicyAuditRetentionRegistry,
    archive_id: &str,
    created_at: u64,
    evaluated_at: u64,
) -> RetentionEvaluationRecord {
    AnchorPolicyAuditRetentionEvaluator::evaluate(
        registry,
        "standard",
        archive_id,
        created_at,
        evaluated_at,
        true,
    )
    .expect("evaluation succeeds")
}

fn build_registry() -> AnchorPolicyAuditRetentionRegistry {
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
        .expect("registration succeeds");

    registry
}

#[test]
fn report_creation_preserves_metadata() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-001",
        10_000,
        10_600,
    );

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    assert_eq!(report.version(), 1);
    assert_eq!(report.generated_at_unix_ms(), 20_000);
    assert_eq!(report.len(), 1);
    assert!(!report.is_empty());
    assert_eq!(report.records()[0].archive_id(), "archive-001");
    assert!(report.validate().is_ok());
}

#[test]
fn report_generates_integrity_hash() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-002",
        10_000,
        10_600,
    );

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    assert_eq!(report.integrity_hash().len(), 64);
}

#[test]
fn report_json_round_trip_preserves_data() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-003",
        10_000,
        10_600,
    );

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    let json = report.to_json().expect("serialization succeeds");

    let restored = AnchorPolicyAuditRetentionReport::from_json(&json)
        .expect("deserialization succeeds");

    assert_eq!(restored, report);
    assert!(restored.validate().is_ok());
}

#[test]
fn report_supports_multiple_records() {
    let registry = build_registry();

    let first = create_record(
        &registry,
        "archive-004",
        10_000,
        10_600,
    );

    let second = create_record(
        &registry,
        "archive-005",
        20_000,
        20_700,
    );

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![first, second],
        30_000,
    )
    .expect("report creation succeeds");

    assert_eq!(report.len(), 2);
    assert_eq!(report.records()[0].archive_id(), "archive-004");
    assert_eq!(report.records()[1].archive_id(), "archive-005");
}

#[test]
fn empty_report_is_rejected() {
    let result = AnchorPolicyAuditRetentionReport::create(
        Vec::new(),
        20_000,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportError::EmptyReport
    );
}

#[test]
fn zero_generation_timestamp_is_rejected() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-006",
        10_000,
        10_600,
    );

    let result = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        0,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportError::InvalidTimestamp
    );
}

#[test]
fn modified_report_content_fails_integrity_validation() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-007",
        10_000,
        10_600,
    );

    let mut report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    report.records[0].archive_id = "modified-archive".to_owned();

    assert_eq!(
        report.validate().unwrap_err(),
        RetentionReportError::IntegrityMismatch
    );
}

#[test]
fn modified_integrity_hash_is_rejected() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-008",
        10_000,
        10_600,
    );

    let mut report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    report.integrity_hash = "invalid-hash".to_owned();

    assert_eq!(
        report.validate().unwrap_err(),
        RetentionReportError::IntegrityMismatch
    );
}

#[test]
fn invalid_json_is_rejected() {
    let result = AnchorPolicyAuditRetentionReport::from_json(
        "{ invalid json",
    );

    assert!(matches!(
        result,
        Err(RetentionReportError::Serialization(_))
    ));
}

#[test]
fn report_json_contains_version_and_hash() {
    let registry = build_registry();

    let record = create_record(
        &registry,
        "archive-009",
        10_000,
        10_600,
    );

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    let json = report.to_json().expect("serialization succeeds");

    assert!(json.contains("\"version\""));
    assert!(json.contains("\"integrity_hash\""));
    assert!(json.contains("\"generated_at_unix_ms\""));
}
