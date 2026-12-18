use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
    RetentionArchiveExportEvaluationReportExportError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::{
    RetentionArchiveReportImportEvaluationExportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_registry::{
    RetentionArchiveReportImportEvaluationExportRegistry,
};

fn create_export() -> RetentionArchiveExportEvaluationReportExport {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();
    registry.register("secondary").unwrap();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            5_000,
        )
        .unwrap();

    RetentionArchiveExportEvaluationReportExport::create(report, 6_000)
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
fn preserves_store_statistics() {
    let export = create_export();

    assert_eq!(export.total_stores(), 2);
    assert_eq!(export.valid_stores(), 2);
    assert_eq!(export.invalid_stores(), 0);
    assert_eq!(export.total_exports(), 0);
}

#[test]
fn serializes_export_to_json() {
    let export = create_export();

    let json = export.to_json().unwrap();

    assert!(!json.is_empty());
    assert!(json.contains("exported_at_unix_ms"));
    assert!(json.contains("evaluated_at_unix_ms"));
}

#[test]
fn deserializes_export_from_json() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExport::from_json(&json)
            .unwrap();

    assert_eq!(restored, original);
    assert!(restored.validate().is_ok());
}

#[test]
fn preserves_export_timestamp_after_round_trip() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExport::from_json(&json)
            .unwrap();

    assert_eq!(restored.exported_at_unix_ms(), 6_000);
}

#[test]
fn preserves_evaluation_timestamp_after_round_trip() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExport::from_json(&json)
            .unwrap();

    assert_eq!(restored.report().evaluated_at_unix_ms(), 5_000);
}

#[test]
fn preserves_store_counts_after_round_trip() {
    let original = create_export();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExport::from_json(&json)
            .unwrap();

    assert_eq!(restored.total_stores(), 2);
    assert_eq!(restored.valid_stores(), 2);
    assert_eq!(restored.invalid_stores(), 0);
}

#[test]
fn serializes_identically_for_equivalent_exports() {
    let first = create_export();
    let second = create_export();

    assert_eq!(first.to_json().unwrap(), second.to_json().unwrap());
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveExportEvaluationReportExport::from_json(
            "{ invalid json",
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportError::Serialization(_))
    ));
}

#[test]
fn rejects_json_with_missing_required_fields() {
    let result =
        RetentionArchiveExportEvaluationReportExport::from_json("{}");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportError::Serialization(_))
    ));
}

#[test]
fn rejects_json_with_invalid_report() {
    let json = r#"{
        "version": 1,
        "exported_at_unix_ms": 6000,
        "report": {}
    }"#;

    let result =
        RetentionArchiveExportEvaluationReportExport::from_json(json);

    assert!(result.is_err());
}
