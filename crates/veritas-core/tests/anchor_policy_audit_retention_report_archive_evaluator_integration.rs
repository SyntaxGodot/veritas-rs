use veritas_core::anchor_policy_audit_retention_report_archive_evaluator::{
    RetentionArchiveCollectionEvaluation,
    RetentionArchiveEvaluationError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_registry::{
    AnchorPolicyAuditRetentionReportArchiveRegistry,
};

#[test]
fn evaluates_empty_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .expect("evaluation succeeds");

    assert_eq!(evaluation.collection_name(), "production");
    assert_eq!(evaluation.collection_revision(), 1);
    assert_eq!(evaluation.archive_count(), 0);
    assert_eq!(evaluation.valid_archive_count(), 0);
    assert_eq!(evaluation.invalid_archive_count(), 0);
    assert!(evaluation.all_archives_valid());
    assert!(evaluation.validate().is_ok());
}

#[test]
fn rejects_unknown_collection() {
    let registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    assert_eq!(
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "missing",
            50_000,
        )
        .unwrap_err(),
        RetentionArchiveEvaluationError::CollectionNotFound(
            "missing".to_owned()
        )
    );
}

#[test]
fn rejects_zero_evaluation_timestamp() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    assert_eq!(
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            0,
        )
        .unwrap_err(),
        RetentionArchiveEvaluationError::InvalidTimestamp
    );
}

#[test]
fn preserves_collection_revision() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    registry
        .replace(
            "production",
            Default::default(),
        )
        .unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .expect("evaluation succeeds");

    assert_eq!(evaluation.collection_revision(), 2);
}

#[test]
fn generates_evaluation_hash() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("research").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "research",
            50_000,
        )
        .expect("evaluation succeeds");

    assert_eq!(evaluation.evaluation_hash().len(), 64);
}

#[test]
fn json_round_trip_preserves_evaluation() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .expect("evaluation succeeds");

    let json = evaluation.to_json().expect("serialization succeeds");

    let restored =
        RetentionArchiveCollectionEvaluation::from_json(&json)
            .expect("deserialization succeeds");

    assert_eq!(restored, evaluation);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_tampered_evaluation_hash() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .expect("evaluation succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &evaluation.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["evaluation_hash"] = serde_json::json!("tampered");

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        RetentionArchiveCollectionEvaluation::from_json(&tampered_json)
            .unwrap_err(),
        RetentionArchiveEvaluationError::IntegrityMismatch
    );
}

#[test]
fn rejects_modified_archive_count() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .expect("evaluation succeeds");

    let mut json: serde_json::Value =
        serde_json::from_str(
            &evaluation.to_json().expect("serialization succeeds"),
        )
        .expect("valid JSON");

    json["archive_count"] = serde_json::json!(1);

    let tampered_json =
        serde_json::to_string(&json).expect("JSON serialization succeeds");

    assert_eq!(
        RetentionArchiveCollectionEvaluation::from_json(&tampered_json)
            .unwrap_err(),
        RetentionArchiveEvaluationError::IntegrityMismatch
    );
}

#[test]
fn rejects_invalid_json() {
    assert!(matches!(
        RetentionArchiveCollectionEvaluation::from_json("{ invalid"),
        Err(RetentionArchiveEvaluationError::Serialization(_))
    ));
}

#[test]
fn exposes_evaluation_version() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let evaluation =
        RetentionArchiveCollectionEvaluation::evaluate(
            &registry,
            "production",
            50_000,
        )
        .unwrap();

    assert_eq!(evaluation.version(), 1);
    assert_eq!(evaluation.evaluated_at_unix_ms(), 50_000);
}
