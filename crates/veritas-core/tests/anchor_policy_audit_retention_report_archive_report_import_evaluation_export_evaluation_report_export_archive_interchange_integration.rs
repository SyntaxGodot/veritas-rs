use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange::{
    RetentionArchiveExportEvaluationReportArchiveInterchange,
    RetentionArchiveExportEvaluationReportArchiveInterchangeError,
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
            10_000,
        )
        .unwrap();

    let export =
        RetentionArchiveExportEvaluationReportExport::create(
            report,
            10_001,
        )
        .unwrap();

    RetentionArchiveExportEvaluationReportExportArchive::create(
        "interchange-test-archive",
        export,
        10_002,
    )
    .unwrap()
}

#[test]
fn creates_interchange_from_valid_archive() {
    let archive = create_archive();

    let interchange =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            archive,
        )
        .unwrap();

    assert_eq!(interchange.version(), 1);
    assert_eq!(
        interchange.archive().archive_id(),
        "interchange-test-archive"
    );
    assert!(interchange.validate().is_ok());
}

#[test]
fn serializes_interchange_to_json() {
    let interchange =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            create_archive(),
        )
        .unwrap();

    let json = interchange.to_json().unwrap();

    assert!(json.contains("interchange-test-archive"));
    assert!(json.contains("\"version\""));
    assert!(json.contains("\"archive\""));
}

#[test]
fn deserializes_interchange_from_json() {
    let original =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            create_archive(),
        )
        .unwrap();

    let json = original.to_json().unwrap();

    let decoded =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            &json,
        )
        .unwrap();

    assert_eq!(decoded, original);
}

#[test]
fn preserves_archive_identity_after_round_trip() {
    let original =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            create_archive(),
        )
        .unwrap();

    let json = original.to_json().unwrap();

    let decoded =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            &json,
        )
        .unwrap();

    assert_eq!(
        decoded.archive().archive_id(),
        original.archive().archive_id()
    );

    assert_eq!(
        decoded.archive().archived_at_unix_ms(),
        original.archive().archived_at_unix_ms()
    );
}

#[test]
fn consumes_interchange_into_archive() {
    let interchange =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            create_archive(),
        )
        .unwrap();

    let archive = interchange.into_archive();

    assert_eq!(
        archive.archive_id(),
        "interchange-test-archive"
    );
}

#[test]
fn rejects_unsupported_interchange_version() {
    let json = r#"{
        "version": 999,
        "archive": {}
    }"#;

    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            json,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeError::UnsupportedVersion(999))
    ));
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            "{ invalid json",
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeError::Deserialization(_))
    ));
}

#[test]
fn rejects_missing_archive_field() {
    let json = r#"{"version":1}"#;

    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            json,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeError::Deserialization(_))
    ));
}

#[test]
fn rejects_wrong_version_type() {
    let json = r#"{
        "version": "one",
        "archive": {}
    }"#;

    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchange::from_json(
            json,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeError::Deserialization(_))
    ));
}

#[test]
fn generated_json_is_stable_for_identical_input() {
    let archive = create_archive();

    let first =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            archive.clone(),
        )
        .unwrap();

    let second =
        RetentionArchiveExportEvaluationReportArchiveInterchange::new(
            archive,
        )
        .unwrap();

    assert_eq!(
        first.to_json().unwrap(),
        second.to_json().unwrap()
    );
}
