use veritas_core::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_evaluator::{
    RetentionArchiveReportCollectionEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_export::{
    RetentionArchiveEvaluationReportExport,
    RetentionArchiveEvaluationReportExportError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
};

fn sample_report() -> RetentionArchiveEvaluationReport {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();
    registry.register("primary").unwrap();

    let evaluation =
        RetentionArchiveReportCollectionEvaluation::evaluate(
            &registry,
            "primary",
            1_000,
        )
        .unwrap();

    RetentionArchiveEvaluationReport::create(vec![evaluation], 2_000)
        .unwrap()
}

#[test]
fn export_creation_preserves_report() {
    let report = sample_report();

    let export =
        RetentionArchiveEvaluationReportExport::create(report.clone(), 3_000)
            .unwrap();

    assert_eq!(export.exported_at_unix_ms(), 3_000);
    assert_eq!(export.report(), &report);
    assert!(export.validate().is_ok());
}

#[test]
fn export_rejects_zero_timestamp() {
    let result =
        RetentionArchiveEvaluationReportExport::create(sample_report(), 0);

    assert!(matches!(
        result,
        Err(RetentionArchiveEvaluationReportExportError::InvalidTimestamp)
    ));
}

#[test]
fn export_json_round_trip_preserves_data() {
    let export =
        RetentionArchiveEvaluationReportExport::create(sample_report(), 4_000)
            .unwrap();

    let json = export.to_json().unwrap();

    let restored =
        RetentionArchiveEvaluationReportExport::from_json(&json).unwrap();

    assert_eq!(restored, export);
    assert!(restored.validate().is_ok());
}

#[test]
fn export_integrity_hash_is_deterministic() {
    let report = sample_report();

    let first =
        RetentionArchiveEvaluationReportExport::create(report.clone(), 5_000)
            .unwrap();

    let second =
        RetentionArchiveEvaluationReportExport::create(report, 5_000).unwrap();

    assert_eq!(first.integrity_hash(), second.integrity_hash());
}

#[test]
fn export_json_contains_version_and_report_data() {
    let export =
        RetentionArchiveEvaluationReportExport::create(sample_report(), 6_000)
            .unwrap();

    let json = export.to_json().unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();

    assert!(value.get("version").is_some());
    assert!(value.get("exported_at_unix_ms").is_some());
    assert!(value.get("report").is_some());
    assert!(value.get("integrity_hash").is_some());
}

#[test]
fn export_validation_succeeds_after_serialization() {
    let export =
        RetentionArchiveEvaluationReportExport::create(sample_report(), 7_000)
            .unwrap();

    let json = export.to_json().unwrap();
    let restored =
        RetentionArchiveEvaluationReportExport::from_json(&json).unwrap();

    restored.validate().unwrap();
}
