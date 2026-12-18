use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluator::{
    RetentionArchiveReportImportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export::{
    RetentionArchiveReportImportEvaluationExport,
    RetentionArchiveReportImportEvaluationExportError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_registry::{
    RetentionArchiveEvaluationReportImportRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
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

fn create_export() -> RetentionArchiveReportImportEvaluationExport {
    let mut registry = RetentionArchiveEvaluationReportImportRegistry::new();
    registry.register("primary").unwrap();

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

    RetentionArchiveReportImportEvaluationExport::create(report, 6_000)
        .unwrap()
}

#[test]
fn creates_valid_export() {
    let export = create_export();

    assert!(export.validate().is_ok());
    assert_eq!(export.version(), 1);
    assert_eq!(export.exported_at_unix_ms(), 6_000);
}

#[test]
fn preserves_report_statistics() {
    let export = create_export();

    assert_eq!(export.registry_name(), "primary");
    assert_eq!(export.total_imports(), 1);
    assert_eq!(export.valid_imports(), 1);
    assert_eq!(export.invalid_imports(), 0);
}

#[test]
fn serializes_export_to_json() {
    let export = create_export();

    let json = export.to_json().unwrap();

    assert!(!json.is_empty());
    assert!(json.contains("primary"));
    assert!(json.contains("import-1"));
}

#[test]
fn deserializes_export_from_json() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveReportImportEvaluationExport::from_json(&json)
            .unwrap();

    assert_eq!(restored, original);
    assert!(restored.validate().is_ok());
}

#[test]
fn preserves_export_timestamp_after_round_trip() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveReportImportEvaluationExport::from_json(&json)
            .unwrap();

    assert_eq!(restored.exported_at_unix_ms(), 6_000);
}

#[test]
fn preserves_import_evaluation_counts_after_round_trip() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveReportImportEvaluationExport::from_json(&json)
            .unwrap();

    assert_eq!(restored.total_imports(), 1);
    assert_eq!(restored.valid_imports(), 1);
    assert_eq!(restored.invalid_imports(), 0);
}

#[test]
fn serializes_identically_for_repeated_exports() {
    let first = create_export();
    let second = create_export();

    assert_eq!(first.to_json().unwrap(), second.to_json().unwrap());
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveReportImportEvaluationExport::from_json(
            "{ invalid json",
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportError::Serialization(_))
    ));
}

#[test]
fn rejects_json_with_missing_required_fields() {
    let result =
        RetentionArchiveReportImportEvaluationExport::from_json("{}");

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportError::Serialization(_))
    ));
}

#[test]
fn rejects_json_with_invalid_report_structure() {
    let json = r#"{
        "version": 1,
        "exported_at_unix_ms": 6000,
        "report": {}
    }"#;

    let result =
        RetentionArchiveReportImportEvaluationExport::from_json(json);

    assert!(result.is_err());
}
