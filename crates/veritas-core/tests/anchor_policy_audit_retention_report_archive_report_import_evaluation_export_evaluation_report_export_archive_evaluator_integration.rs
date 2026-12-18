use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_evaluator::{
    RetentionArchiveExportEvaluationReportArchiveEvaluator,
    RetentionArchiveExportEvaluationReportArchiveEvaluationError,
    RetentionArchiveExportEvaluationReportArchiveStoreEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_registry::{
    RetentionArchiveExportEvaluationReportExportArchiveRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
};

#[test]
fn evaluates_empty_registry() {
    let registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            1_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 0);
    assert_eq!(report.valid_stores(), 0);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_archives(), 0);
    assert!(report.is_fully_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn evaluates_single_empty_store() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            2_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 1);
    assert_eq!(report.valid_stores(), 1);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_archives(), 0);
    assert!(report.is_fully_valid());
}

#[test]
fn evaluates_multiple_stores() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();
    registry.register("research").unwrap();
    registry.register("staging").unwrap();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            3_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 3);
    assert_eq!(report.valid_stores(), 3);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_archives(), 0);
    assert!(report.is_fully_valid());
}

#[test]
fn preserves_evaluation_timestamp() {
    let registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            123_456,
        )
        .unwrap();

    assert_eq!(report.evaluated_at_unix_ms(), 123_456);
}

#[test]
fn reports_current_format_version() {
    let registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            4_000,
        )
        .unwrap();

    assert_eq!(report.version(), 1);
}

#[test]
fn evaluates_stores_in_deterministic_order() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("zeta").unwrap();
    registry.register("alpha").unwrap();
    registry.register("middle").unwrap();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    let names: Vec<&str> = report
        .store_evaluations()
        .iter()
        .map(|evaluation| evaluation.registry_name())
        .collect();

    assert_eq!(names, vec!["alpha", "middle", "zeta"]);
}

#[test]
fn records_store_revisions() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();

    registry
        .replace(
            "production",
            InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new(),
        )
        .unwrap();

    let report =
        RetentionArchiveExportEvaluationReportArchiveEvaluator::evaluate(
            &registry,
            6_000,
        )
        .unwrap();

    assert_eq!(
        report.store_evaluations()[0].revision(),
        2
    );
}

#[test]
fn validates_individual_store_evaluation() {
    let evaluation =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            "production",
            1,
            4,
            true,
            None,
        )
        .unwrap();

    assert!(evaluation.validate().is_ok());
    assert!(evaluation.is_valid());
    assert_eq!(evaluation.archive_count(), 4);
    assert_eq!(evaluation.error(), None);
}

#[test]
fn rejects_empty_store_evaluation_name() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            " ",
            1,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn rejects_zero_store_revision() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            "production",
            0,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveEvaluationError::InvalidRevision)
    ));
}

#[test]
fn rejects_valid_result_with_error() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            "production",
            1,
            0,
            true,
            Some("unexpected error".to_string()),
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveEvaluationError::InconsistentResult)
    ));
}

#[test]
fn rejects_invalid_result_without_error() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            "production",
            1,
            0,
            false,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveEvaluationError::MissingError)
    ));
}

#[test]
fn accepts_invalid_result_with_explanation() {
    let evaluation =
        RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
            "production",
            1,
            0,
            false,
            Some("store validation failed".to_string()),
        )
        .unwrap();

    assert!(!evaluation.is_valid());
    assert_eq!(
        evaluation.error(),
        Some("store validation failed")
    );
    assert!(evaluation.validate().is_ok());
}
