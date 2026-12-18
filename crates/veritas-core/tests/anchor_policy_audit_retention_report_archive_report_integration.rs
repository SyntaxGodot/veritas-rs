use veritas_core::anchor_policy_audit_retention_report_archive_evaluator::{
    RetentionArchiveCollectionEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
    RetentionArchiveEvaluationReportError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_registry::{
    AnchorPolicyAuditRetentionReportArchiveRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_store::{
    InMemoryRetentionReportArchiveStore,
};

fn empty_evaluation(
    collection_name: &str,
    evaluated_at_unix_ms: u64,
) -> RetentionArchiveCollectionEvaluation {
    let registry = AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    RetentionArchiveCollectionEvaluation::evaluate(
        &registry,
        collection_name,
        evaluated_at_unix_ms,
    )
    .expect("empty collection evaluation should succeed")
}

#[test]
fn creates_report_from_collection_evaluations() {
    let first = empty_evaluation("primary", 1_000);
    let second = empty_evaluation("secondary", 1_000);

    let report = RetentionArchiveEvaluationReport::create(
        vec![first, second],
        2_000,
    )
    .expect("report creation should succeed");

    assert_eq!(report.version(), 1);
    assert_eq!(report.generated_at_unix_ms(), 2_000);
    assert_eq!(report.collection_count(), 2);
    assert_eq!(report.archive_count(), 0);
    assert_eq!(report.valid_archive_count(), 0);
    assert_eq!(report.invalid_archive_count(), 0);
    assert!(report.all_archives_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn supports_empty_reports() {
    let report = RetentionArchiveEvaluationReport::create(
        Vec::new(),
        2_000,
    )
    .expect("empty report should be valid");

    assert!(report.is_empty());
    assert_eq!(report.collection_count(), 0);
    assert_eq!(report.archive_count(), 0);
    assert!(report.validate().is_ok());
}

#[test]
fn serializes_and_restores_report() {
    let evaluation = empty_evaluation("primary", 1_000);

    let report = RetentionArchiveEvaluationReport::create(
        vec![evaluation],
        2_000,
    )
    .expect("report creation should succeed");

    let json = report.to_json().expect("serialization should succeed");

    let restored =
        RetentionArchiveEvaluationReport::from_json(&json)
            .expect("deserialization should succeed");

    assert_eq!(report, restored);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_duplicate_collection_names() {
    let first = empty_evaluation("primary", 1_000);
    let second = empty_evaluation("primary", 2_000);

    let result = RetentionArchiveEvaluationReport::create(
        vec![first, second],
        3_000,
    );

    assert!(matches!(
        result,
        Err(
            RetentionArchiveEvaluationReportError::DuplicateCollection(_)
        )
    ));
}

#[test]
fn rejects_zero_generation_timestamp() {
    let result =
        RetentionArchiveEvaluationReport::create(Vec::new(), 0);

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportError::InvalidTimestamp)
    );
}

#[test]
fn detects_modified_integrity_hash() {
    let evaluation = empty_evaluation("primary", 1_000);

    let report = RetentionArchiveEvaluationReport::create(
        vec![evaluation],
        2_000,
    )
    .expect("report creation should succeed");

    let mut json: serde_json::Value =
        serde_json::from_str(&report.to_json().unwrap()).unwrap();

    json["integrity_hash"] =
        serde_json::Value::String("0".repeat(64));

    let tampered = serde_json::to_string(&json).unwrap();

    assert!(matches!(
        RetentionArchiveEvaluationReport::from_json(&tampered),
        Err(RetentionArchiveEvaluationReportError::IntegrityMismatch)
    ));
}

#[test]
fn exposes_stable_integrity_hash_for_unchanged_report() {
    let evaluation = empty_evaluation("primary", 1_000);

    let first = RetentionArchiveEvaluationReport::create(
        vec![evaluation.clone()],
        2_000,
    )
    .expect("first report should succeed");

    let second = RetentionArchiveEvaluationReport::create(
        vec![evaluation],
        2_000,
    )
    .expect("second report should succeed");

    assert_eq!(first.integrity_hash(), second.integrity_hash());
}

#[test]
fn reports_empty_collection_as_valid() {
    let registry = AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    let evaluation = RetentionArchiveCollectionEvaluation::evaluate(
        &registry,
        "empty",
        1_000,
    )
    .expect("evaluation should succeed");

    assert_eq!(evaluation.archive_count(), 0);
    assert_eq!(evaluation.valid_archive_count(), 0);
    assert_eq!(evaluation.invalid_archive_count(), 0);
    assert!(evaluation.all_archives_valid());
}

#[test]
fn can_construct_archive_store_for_collection_setup() {
    let store = InMemoryRetentionReportArchiveStore::new();

    assert_eq!(store.len(), 0);
    assert!(store.is_empty());
    assert!(store.validate().is_ok());
}
