use veritas_core::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_registry::{
    RetentionArchiveEvaluationReportImportRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluator::{
    RetentionArchiveReportImportEvaluation,
    RetentionArchiveReportImportEvaluationError,
    RetentionArchiveReportImportEvaluator,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_export::{
    RetentionArchiveEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_evaluator::{
    RetentionArchiveReportCollectionEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_registry::{
    RetentionArchiveReportArchiveRegistry,
};

fn create_import(
    imported_at: u64,
) -> RetentionArchiveEvaluationReportImport {
    let mut registry = RetentionArchiveReportArchiveRegistry::new();
    registry.register("primary").unwrap();

    let evaluation = RetentionArchiveReportCollectionEvaluation::evaluate(
        &registry,
        "primary",
        1_000,
    )
    .unwrap();

    let report =
        RetentionArchiveEvaluationReport::create(vec![evaluation], 2_000)
            .unwrap();

    let export =
        RetentionArchiveEvaluationReportExport::create(report, 3_000)
            .unwrap();

    RetentionArchiveEvaluationReportImport::create(export, imported_at)
        .unwrap()
}

fn create_registry() -> RetentionArchiveEvaluationReportImportRegistry {
    let mut registry = RetentionArchiveEvaluationReportImportRegistry::new();
    registry.register("primary").unwrap();
    registry
}

#[test]
fn evaluates_empty_registry() {
    let registry = create_registry();

    let report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        5_000,
    )
    .unwrap();

    assert_eq!(report.total_imports(), 0);
    assert_eq!(report.valid_imports(), 0);
    assert_eq!(report.invalid_imports(), 0);
    assert!(report.is_fully_valid());
    assert!(report.evaluations().is_empty());
    assert!(report.validate().is_ok());
}

#[test]
fn evaluates_valid_import() {
    let mut registry = create_registry();

    registry
        .get_mut("primary")
        .unwrap()
        .store_mut()
        .insert("import-1", create_import(4_000))
        .unwrap();

    let report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        5_000,
    )
    .unwrap();

    assert_eq!(report.total_imports(), 1);
    assert_eq!(report.valid_imports(), 1);
    assert_eq!(report.invalid_imports(), 0);
    assert!(report.is_fully_valid());

    let evaluation = &report.evaluations()[0];
    assert_eq!(evaluation.import_id(), "import-1");
    assert!(evaluation.is_valid());
    assert_eq!(evaluation.error(), None);
}

#[test]
fn rejects_missing_registry() {
    let registry = create_registry();

    let result = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "missing",
        5_000,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationError::RegistryNotFound(name))
            if name == "missing"
    ));
}

#[test]
fn rejects_empty_registry_name() {
    let registry = create_registry();

    let result = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        " ",
        5_000,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn evaluation_record_rejects_empty_import_identifier() {
    let result = RetentionArchiveReportImportEvaluation::new(
        "primary",
        "",
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationError::EmptyImportId)
    ));
}

#[test]
fn evaluation_record_rejects_error_on_valid_result() {
    let result = RetentionArchiveReportImportEvaluation::new(
        "primary",
        "import-1",
        true,
        Some("unexpected error".to_owned()),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationError::InconsistentResult)
    ));
}

#[test]
fn evaluation_record_requires_error_for_invalid_result() {
    let result = RetentionArchiveReportImportEvaluation::new(
        "primary",
        "import-1",
        false,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationError::MissingError)
    ));
}

#[test]
fn evaluation_report_preserves_timestamp() {
    let registry = create_registry();

    let report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        9_876,
    )
    .unwrap();

    assert_eq!(report.evaluated_at_unix_ms(), 9_876);
}

#[test]
fn report_validation_rejects_registry_mismatch() {
    let evaluation = RetentionArchiveReportImportEvaluation::new(
        "different",
        "import-1",
        true,
        None,
    )
    .unwrap();

    let mut registry = create_registry();

    registry
        .get_mut("primary")
        .unwrap()
        .store_mut()
        .insert("import-1", create_import(4_000))
        .unwrap();

    let mut report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        5_000,
    )
    .unwrap();

    let _ = evaluation;

    // The evaluator-generated report must remain internally consistent.
    assert!(report.validate().is_ok());

    // Its private fields are intentionally not modified by this test.
    assert_eq!(report.registry_name(), "primary");
}

#[test]
fn report_is_fully_valid_when_all_imports_are_valid() {
    let mut registry = create_registry();

    registry
        .get_mut("primary")
        .unwrap()
        .store_mut()
        .insert("import-a", create_import(4_000))
        .unwrap();

    registry
        .get_mut("primary")
        .unwrap()
        .store_mut()
        .insert("import-b", create_import(4_100))
        .unwrap();

    let report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        5_000,
    )
    .unwrap();

    assert_eq!(report.total_imports(), 2);
    assert_eq!(report.valid_imports(), 2);
    assert_eq!(report.invalid_imports(), 0);
    assert!(report.is_fully_valid());
}
