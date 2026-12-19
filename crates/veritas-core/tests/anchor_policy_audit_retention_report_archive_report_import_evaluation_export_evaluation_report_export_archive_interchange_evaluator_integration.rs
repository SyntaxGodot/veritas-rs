#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluator::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluator,
    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry,
};

#[test]
fn collection_evaluation_accepts_valid_result() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            "primary",
            1,
            3,
            true,
            None,
        )
        .expect("valid evaluation should be accepted");

    assert_eq!(result.collection_name(), "primary");
    assert_eq!(result.revision(), 1);
    assert_eq!(result.entry_count(), 3);
    assert!(result.is_valid());
    assert_eq!(result.error(), None);
    assert!(result.validate().is_ok());
}

#[test]
fn collection_evaluation_accepts_invalid_result_with_error() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            "secondary",
            2,
            1,
            false,
            Some("invalid interchange".to_owned()),
        )
        .expect("invalid result with explanation should be accepted");

    assert!(!result.is_valid());
    assert_eq!(result.error(), Some("invalid interchange"));
    assert!(result.validate().is_ok());
}

#[test]
fn collection_evaluation_rejects_empty_name() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            " ",
            1,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::EmptyCollectionName)
    ));
}

#[test]
fn collection_evaluation_rejects_zero_revision() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            "primary",
            0,
            0,
            true,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InvalidRevision)
    ));
}

#[test]
fn collection_evaluation_rejects_error_on_valid_result() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            "primary",
            1,
            0,
            true,
            Some("unexpected error".to_owned()),
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InconsistentResult)
    ));
}

#[test]
fn collection_evaluation_rejects_missing_error_on_invalid_result() {
    let result =
        RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
            "primary",
            1,
            0,
            false,
            None,
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::MissingError)
    ));
}

#[test]
fn evaluator_handles_empty_registry() {
    let registry = RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluator::evaluate(
            &registry,
            1_800_000_000_000,
        )
        .expect("empty registry should be evaluable");

    assert_eq!(report.version(), RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION);
    assert_eq!(report.evaluated_at_unix_ms(), 1_800_000_000_000);
    assert_eq!(report.total_collections(), 0);
    assert_eq!(report.valid_collections(), 0);
    assert_eq!(report.invalid_collections(), 0);
    assert_eq!(report.total_entries(), 0);
    assert!(report.is_fully_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn aggregate_report_rejects_mismatched_counts() {
    let report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
            evaluated_at_unix_ms: 1,
            total_collections: 1,
            valid_collections: 1,
            invalid_collections: 0,
            total_entries: 0,
            collection_evaluations: Vec::new(),
        };

    assert!(matches!(
        report.validate(),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::CountMismatch)
    ));
}

#[test]
fn aggregate_report_rejects_unsupported_version() {
    let report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
            version: u32::MAX,
            evaluated_at_unix_ms: 1,
            total_collections: 0,
            valid_collections: 0,
            invalid_collections: 0,
            total_entries: 0,
            collection_evaluations: Vec::new(),
        };

    assert!(matches!(
        report.validate(),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::UnsupportedVersion(_))
    ));
}

#[test]
fn aggregate_report_accepts_consistent_empty_report() {
    let report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
            evaluated_at_unix_ms: 42,
            total_collections: 0,
            valid_collections: 0,
            invalid_collections: 0,
            total_entries: 0,
            collection_evaluations: Vec::new(),
        };

    assert!(report.validate().is_ok());
    assert!(report.is_fully_valid());
}
