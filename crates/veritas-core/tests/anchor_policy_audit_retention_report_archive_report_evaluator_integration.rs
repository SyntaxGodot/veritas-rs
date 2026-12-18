use veritas_core::anchor_policy_audit_retention_report_archive_report_evaluator::{
    RetentionArchiveReportCollectionEvaluation,
    RetentionArchiveReportCollectionEvaluationError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
};

#[test]
fn evaluates_registered_empty_collection() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .expect("evaluation should succeed");

    assert_eq!(evaluation.version(), 1);
    assert_eq!(evaluation.collection_name(), "primary");
    assert_eq!(evaluation.collection_revision(), 1);
    assert_eq!(evaluation.report_count(), 0);
    assert_eq!(evaluation.evaluated_at_unix_ms(), 1_000);
    assert!(evaluation.all_reports_valid());
    assert!(evaluation.validate().is_ok());
}

#[test]
fn rejects_unknown_collection() {
    let registry = RetentionArchiveEvaluationReportRegistry::new();

    let result = RetentionArchiveReportCollectionEvaluation::evaluate(
        &registry,
        "missing",
        1_000,
    );

    assert_eq!(
        result,
        Err(
            RetentionArchiveReportCollectionEvaluationError::CollectionNotFound(
                "missing".to_owned()
            )
        )
    );
}

#[test]
fn rejects_zero_timestamp() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let result = RetentionArchiveReportCollectionEvaluation::evaluate(
        &registry,
        "primary",
        0,
    );

    assert_eq!(
        result,
        Err(
            RetentionArchiveReportCollectionEvaluationError::InvalidTimestamp
        )
    );
}

#[test]
fn serializes_and_restores_evaluation() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    let json = evaluation.to_json().unwrap();

    let restored =
        RetentionArchiveReportCollectionEvaluation::from_json(&json)
            .unwrap();

    assert_eq!(evaluation, restored);
    assert!(restored.validate().is_ok());
}

#[test]
fn rejects_modified_evaluation_hash() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    let mut json: serde_json::Value =
        serde_json::from_str(&evaluation.to_json().unwrap()).unwrap();

    json["evaluation_hash"] =
        serde_json::Value::String("0".repeat(64));

    let tampered = serde_json::to_string(&json).unwrap();

    assert_eq!(
        RetentionArchiveReportCollectionEvaluation::from_json(&tampered),
        Err(
            RetentionArchiveReportCollectionEvaluationError::IntegrityMismatch
        )
    );
}

#[test]
fn evaluation_hash_is_deterministic_for_identical_inputs() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let first =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    let second =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    assert_eq!(first.evaluation_hash(), second.evaluation_hash());
}

#[test]
fn reflects_collection_revision_after_replacement() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    registry
        .replace(
            "primary",
            Default::default(),
        )
        .unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            2_000,
        )
        .unwrap();

    assert_eq!(evaluation.collection_revision(), 2);
}

#[test]
fn rejects_invalid_json() {
    let result =
        RetentionArchiveReportCollectionEvaluation::from_json(
            "{invalid-json",
        );

    assert!(matches!(
        result,
        Err(
            RetentionArchiveReportCollectionEvaluationError::Serialization(_)
        )
    ));
}
