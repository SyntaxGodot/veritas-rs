use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::{
    RetentionArchiveReportImportEvaluationExportEvaluator,
    RetentionArchiveReportImportEvaluationExportEvaluationError,
    RetentionArchiveReportImportEvaluationExportStoreEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_registry::{
    RetentionArchiveReportImportEvaluationExportRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_store::{
    InMemoryRetentionArchiveReportImportEvaluationExportStore,
};

#[test]
fn evaluates_empty_registry() {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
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
fn evaluates_one_empty_store() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();
    registry.register("primary").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 1);
    assert_eq!(report.valid_stores(), 1);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_exports(), 0);
    assert!(report.is_fully_valid());
}

#[test]
fn preserves_evaluation_timestamp() {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            9_876,
        )
        .unwrap();

    assert_eq!(report.evaluated_at_unix_ms(), 9_876);
}

#[test]
fn evaluates_multiple_stores() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();
    registry.register("gamma").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    assert_eq!(report.total_stores(), 3);
    assert_eq!(report.valid_stores(), 3);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_exports(), 0);
    assert!(report.is_fully_valid());
}

#[test]
fn preserves_registry_names_and_revisions() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    registry
        .replace(
            "primary",
            InMemoryRetentionArchiveReportImportEvaluationExportStore::new(),
        )
        .unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    let evaluation = &report.store_evaluations()[0];

    assert_eq!(evaluation.registry_name(), "primary");
    assert_eq!(evaluation.revision(), 2);
    assert!(evaluation.is_valid());
}

#[test]
fn evaluation_records_are_sorted_by_registry_name() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("gamma").unwrap();
    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    let names: Vec<&str> = report
        .store_evaluations()
        .iter()
        .map(|evaluation| evaluation.registry_name())
        .collect();

    assert_eq!(names, vec!["alpha", "beta", "gamma"]);
}

#[test]
fn rejects_evaluation_with_empty_registry_name() {
    let result = RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
        "",
        1,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn rejects_evaluation_with_zero_revision() {
    let result = RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
        "primary",
        0,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportEvaluationError::InvalidRevision)
    ));
}

#[test]
fn rejects_error_on_valid_evaluation() {
    let result = RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
        "primary",
        1,
        0,
        true,
        Some("unexpected".to_owned()),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportEvaluationError::InconsistentResult)
    ));
}

#[test]
fn requires_error_on_invalid_evaluation() {
    let result = RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
        "primary",
        1,
        0,
        false,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportEvaluationError::MissingError)
    ));
}

#[test]
fn validates_individual_store_evaluation() {
    let evaluation = RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
        "primary",
        1,
        4,
        true,
        None,
    )
    .unwrap();

    assert!(evaluation.validate().is_ok());
    assert_eq!(evaluation.export_count(), 4);
}

#[test]
fn report_version_is_supported() {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    assert_eq!(report.version(), 1);
}

#[test]
fn validates_report_counters() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();
    registry.register("secondary").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    assert_eq!(
        report.total_stores(),
        report.valid_stores() + report.invalid_stores()
    );

    assert!(report.validate().is_ok());
}

#[test]
fn reports_zero_exports_for_empty_stores() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();
    registry.register("secondary").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    assert_eq!(report.total_exports(), 0);

    for evaluation in report.store_evaluations() {
        assert_eq!(evaluation.export_count(), 0);
    }
}
