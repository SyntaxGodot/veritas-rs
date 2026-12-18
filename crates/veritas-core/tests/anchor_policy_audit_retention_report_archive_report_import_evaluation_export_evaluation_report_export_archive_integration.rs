use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
    RetentionArchiveExportEvaluationReportExportArchiveError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_evaluator::{
    RetentionArchiveExportEvaluationReportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
};

fn create_archive() -> RetentionArchiveExportEvaluationReportExportArchive {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            1_000,
        )
        .unwrap();

    let export =
        RetentionArchiveExportEvaluationReportExport::create(report, 2_000)
            .unwrap();

    RetentionArchiveExportEvaluationReportExportArchive::create(
        "archive-001",
        export,
        3_000,
    )
    .unwrap()
}

#[test]
fn creates_valid_archive() {
    let archive = create_archive();

    assert!(archive.validate().is_ok());
    assert_eq!(archive.version(), 1);
}

#[test]
fn preserves_archive_identifier() {
    let archive = create_archive();

    assert_eq!(archive.archive_id(), "archive-001");
}

#[test]
fn preserves_archive_timestamp() {
    let archive = create_archive();

    assert_eq!(archive.archived_at_unix_ms(), 3_000);
}

#[test]
fn preserves_embedded_export_timestamp() {
    let archive = create_archive();

    assert_eq!(archive.export().exported_at_unix_ms(), 2_000);
}

#[test]
fn preserves_evaluation_timestamp() {
    let archive = create_archive();

    assert_eq!(
        archive.export().report().evaluated_at_unix_ms(),
        1_000
    );
}

#[test]
fn exposes_evaluation_statistics() {
    let archive = create_archive();

    assert_eq!(archive.total_stores(), 0);
    assert_eq!(archive.valid_stores(), 0);
    assert_eq!(archive.invalid_stores(), 0);
}

#[test]
fn serializes_archive_to_json() {
    let archive = create_archive();

    let json = archive.to_json().unwrap();

    assert!(json.contains("archive-001"));
    assert!(json.contains("archived_at_unix_ms"));
    assert!(json.contains("exported_at_unix_ms"));
}

#[test]
fn restores_archive_from_json() {
    let original = create_archive();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExportArchive::from_json(&json)
            .unwrap();

    assert_eq!(restored, original);
    assert!(restored.validate().is_ok());
}

#[test]
fn preserves_all_timestamps_after_round_trip() {
    let original = create_archive();
    let json = original.to_json().unwrap();

    let restored =
        RetentionArchiveExportEvaluationReportExportArchive::from_json(&json)
            .unwrap();

    assert_eq!(restored.archived_at_unix_ms(), 3_000);
    assert_eq!(restored.export().exported_at_unix_ms(), 2_000);
    assert_eq!(
        restored.export().report().evaluated_at_unix_ms(),
        1_000
    );
}

#[test]
fn rejects_empty_archive_identifier() {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            4_000,
        )
        .unwrap();

    let export =
        RetentionArchiveExportEvaluationReportExport::create(report, 5_000)
            .unwrap();

    let result =
        RetentionArchiveExportEvaluationReportExportArchive::create(
            "  ",
            export,
            6_000,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveError::EmptyArchiveId)
    ));
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveExportEvaluationReportExportArchive::from_json(
            "{ invalid",
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveError::Serialization(_))
    ));
}

#[test]
fn rejects_json_with_missing_fields() {
    let result =
        RetentionArchiveExportEvaluationReportExportArchive::from_json("{}");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveError::Serialization(_))
    ));
}

#[test]
fn rejects_invalid_embedded_export() {
    let json = r#"{
        "version": 1,
        "archive_id": "archive-001",
        "archived_at_unix_ms": 3000,
        "export": {}
    }"#;

    let result =
        RetentionArchiveExportEvaluationReportExportArchive::from_json(json);

    assert!(result.is_err());
}

#[test]
fn serializes_equivalent_archives_deterministically() {
    let first = create_archive();
    let second = create_archive();

    assert_eq!(first.to_json().unwrap(), second.to_json().unwrap());
}
