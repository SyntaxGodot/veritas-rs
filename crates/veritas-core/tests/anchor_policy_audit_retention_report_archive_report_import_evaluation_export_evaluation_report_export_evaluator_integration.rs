use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_evaluator::{
    RetentionArchiveExportEvaluationReportEvaluationError,
    RetentionArchiveExportEvaluationReportEvaluator,
    RetentionArchiveExportEvaluationReportStoreEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportStore,
};

fn create_registry() -> RetentionArchiveExportEvaluationReportExportRegistry {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("primary").unwrap();
    registry.register("secondary").unwrap();

    registry
}

#[test]
fn evaluates_empty_registry() {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            1_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 0);
    assert_eq!(report.valid_stores(), 0);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_exports(), 0);
    assert!(report.is_fully_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn evaluates_all_registered_stores() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            2_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 2);
    assert_eq!(report.valid_stores(), 2);
    assert_eq!(report.invalid_stores(), 0);
    assert!(report.is_fully_valid());
}

#[test]
fn preserves_evaluation_timestamp() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            3_000,
        )
        .unwrap();

    assert_eq!(report.evaluated_at_unix_ms(), 3_000);
}

#[test]
fn reports_current_report_version() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            4_000,
        )
        .unwrap();

    assert_eq!(report.version(), 1);
}

#[test]
fn includes_each_registered_store() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    let names: Vec<&str> = report
        .store_evaluations()
        .iter()
        .map(|evaluation| evaluation.registry_name())
        .collect();

    assert_eq!(names, vec!["primary", "secondary"]);
}

#[test]
fn records_store_revisions() {
    let mut registry = create_registry();

    registry
        .replace(
            "primary",
            InMemoryRetentionArchiveExportEvaluationReportExportStore::new(),
        )
        .unwrap();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            6_000,
        )
        .unwrap();

    let primary = report
        .store_evaluations()
        .iter()
        .find(|evaluation| evaluation.registry_name() == "primary")
        .unwrap();

    assert_eq!(primary.revision(), 2);
}

#[test]
fn records_export_counts_per_store() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            7_000,
        )
        .unwrap();

    assert!(report
        .store_evaluations()
        .iter()
        .all(|evaluation| evaluation.export_count() == 0));
}

#[test]
fn validates_successful_store_evaluation() {
    let evaluation =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            "primary",
            1,
            4,
            true,
            None,
        )
        .unwrap();

    assert!(evaluation.validate().is_ok());
    assert!(evaluation.is_valid());
    assert_eq!(evaluation.export_count(), 4);
    assert_eq!(evaluation.error(), None);
}

#[test]
fn rejects_empty_store_evaluation_name() {
    let result =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            " ",
            1,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn rejects_zero_store_revision() {
    let result =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            "primary",
            0,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportEvaluationError::InvalidRevision)
    ));
}

#[test]
fn rejects_successful_evaluation_with_error() {
    let result =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            "primary",
            1,
            0,
            true,
            Some("unexpected error".into()),
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportEvaluationError::InconsistentResult)
    ));
}

#[test]
fn rejects_invalid_evaluation_without_error() {
    let result =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            "primary",
            1,
            0,
            false,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportEvaluationError::MissingError)
    ));
}

#[test]
fn rejects_invalid_evaluation_with_empty_error() {
    let result =
        RetentionArchiveExportEvaluationReportStoreEvaluation::new(
            "primary",
            1,
            0,
            false,
            Some(String::new()),
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportEvaluationError::MissingError)
    ));
}

#[test]
fn produces_consistent_aggregate_report() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            8_000,
        )
        .unwrap();

    assert_eq!(
        report.valid_stores() + report.invalid_stores(),
        report.total_stores()
    );

    assert_eq!(
        report.store_evaluations().len(),
        report.total_stores()
    );

    assert!(report.validate().is_ok());
}

#[test]
fn registry_removal_changes_evaluation_counts() {
    let mut registry = create_registry();

    registry.remove("secondary");

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            9_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 1);
    assert_eq!(report.valid_stores(), 1);
    assert_eq!(report.invalid_stores(), 0);
}

#[test]
fn reports_fully_valid_for_valid_stores() {
    let registry = create_registry();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            10_000,
        )
        .unwrap();

    assert!(report.is_fully_valid());
}
