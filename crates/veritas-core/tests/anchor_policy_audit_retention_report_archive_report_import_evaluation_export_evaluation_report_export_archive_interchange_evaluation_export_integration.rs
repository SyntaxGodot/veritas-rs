#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluator::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError,
    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_VERSION,
};

fn empty_report() -> RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
        version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
        evaluated_at_unix_ms: 1_800_000_000_000,
        total_collections: 0,
        valid_collections: 0,
        invalid_collections: 0,
        total_entries: 0,
        collection_evaluations: Vec::new(),
    }
}

#[test]
fn creates_export_from_valid_report() {
    let export =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::create(
            empty_report(),
            1_800_000_000_100,
        )
        .expect("valid report should be exportable");

    assert_eq!(
        export.version(),
        RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_VERSION
    );
    assert_eq!(export.exported_at_unix_ms(), 1_800_000_000_100);
    assert_eq!(export.total_collections(), 0);
    assert_eq!(export.valid_collections(), 0);
    assert_eq!(export.invalid_collections(), 0);
    assert!(export.validate().is_ok());
}

#[test]
fn serializes_and_deserializes_export() {
    let export =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::create(
            empty_report(),
            1_800_000_000_100,
        )
        .expect("valid report should be exportable");

    let json = export.to_json().expect("serialization should succeed");

    let restored =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::from_json(
            &json,
        )
        .expect("deserialization should succeed");

    assert_eq!(restored, export);
}

#[test]
fn rejects_malformed_json() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::from_json(
            "{ malformed",
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::Deserialization(_))
    ));
}

#[test]
fn rejects_unsupported_export_version() {
    let export =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport {
            version: u32::MAX,
            exported_at_unix_ms: 1,
            report: empty_report(),
        };

    assert!(matches!(
        export.validate(),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::UnsupportedVersion(_))
    ));
}

#[test]
fn rejects_report_with_inconsistent_counts() {
    let invalid_report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
            evaluated_at_unix_ms: 1,
            total_collections: 1,
            valid_collections: 1,
            invalid_collections: 0,
            total_entries: 0,
            collection_evaluations: Vec::new(),
        };

    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::create(
            invalid_report,
            2,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::InvalidReport(_))
    ));
}

#[test]
fn rejects_json_with_unsupported_export_version() {
    let json = format!(
        r#"{{
            "version": {},
            "exported_at_unix_ms": 1,
            "report": {{
                "version": {},
                "evaluated_at_unix_ms": 1,
                "total_collections": 0,
                "valid_collections": 0,
                "invalid_collections": 0,
                "total_entries": 0,
                "collection_evaluations": []
            }}
        }}"#,
        u32::MAX,
        RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION
    );

    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::from_json(
            &json,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportError::UnsupportedVersion(_))
    ));
}
