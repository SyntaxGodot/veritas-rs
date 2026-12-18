use veritas_core::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_evaluator::{
    RetentionArchiveReportCollectionEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_export::{
    RetentionArchiveEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
    RetentionArchiveEvaluationReportImportError,
    RETENTION_ARCHIVE_REPORT_IMPORT_VERSION,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
};

fn sample_export() -> RetentionArchiveEvaluationReportExport {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    let report =
        RetentionArchiveEvaluationReport::create(vec![evaluation], 2_000)
            .unwrap();

    RetentionArchiveEvaluationReportExport::create(report, 3_000).unwrap()
}

#[test]
fn import_creation_preserves_export_and_report() {
    let export = sample_export();
    let expected_report = export.report().clone();

    let imported =
        RetentionArchiveEvaluationReportImport::create(export.clone(), 4_000)
            .unwrap();

    assert_eq!(imported.version(), RETENTION_ARCHIVE_REPORT_IMPORT_VERSION);
    assert_eq!(imported.imported_at_unix_ms(), 4_000);
    assert_eq!(imported.export(), &export);
    assert_eq!(imported.report(), &expected_report);
    assert!(imported.validate().is_ok());
}

#[test]
fn import_rejects_zero_timestamp() {
    let result =
        RetentionArchiveEvaluationReportImport::create(sample_export(), 0);

    assert!(matches!(
        result,
        Err(RetentionArchiveEvaluationReportImportError::InvalidTimestamp)
    ));
}

#[test]
fn import_json_round_trip_preserves_data() {
    let imported =
        RetentionArchiveEvaluationReportImport::create(sample_export(), 5_000)
            .unwrap();

    let json = imported.to_json().unwrap();

    let restored =
        RetentionArchiveEvaluationReportImport::from_json(&json).unwrap();

    assert_eq!(restored, imported);
    assert!(restored.validate().is_ok());
}

#[test]
fn import_rejects_unsupported_version() {
    let imported =
        RetentionArchiveEvaluationReportImport::create(sample_export(), 6_000)
            .unwrap();

    let mut value: serde_json::Value =
        serde_json::from_str(&imported.to_json().unwrap()).unwrap();

    value["version"] = serde_json::json!(999);

    let result =
        RetentionArchiveEvaluationReportImport::from_json(
            &serde_json::to_string(&value).unwrap(),
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveEvaluationReportImportError::UnsupportedVersion(
            999
        ))
    ));
}

#[test]
fn import_json_contains_expected_fields() {
    let imported =
        RetentionArchiveEvaluationReportImport::create(sample_export(), 7_000)
            .unwrap();

    let value: serde_json::Value =
        serde_json::from_str(&imported.to_json().unwrap()).unwrap();

    assert!(value.get("version").is_some());
    assert!(value.get("imported_at_unix_ms").is_some());
    assert!(value.get("export").is_some());
}

#[test]
fn import_validation_checks_embedded_export() {
    let imported =
        RetentionArchiveEvaluationReportImport::create(sample_export(), 8_000)
            .unwrap();

    imported.validate().unwrap();
    imported.export().validate().unwrap();
}
