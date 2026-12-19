#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_evaluator::{
    RetentionArchiveExportEvaluationExportRegistryEvaluationError,
    RetentionArchiveExportEvaluationExportRegistryEvaluationReport,
    RetentionArchiveExportEvaluationExportRegistryEvaluator,
    RetentionArchiveExportEvaluationExportStoreEvaluation,
    RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry,
};

#[test]
fn evaluates_empty_registry() {
    let registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    let report = RetentionArchiveExportEvaluationExportRegistryEvaluator::evaluate(
        &registry,
        1_800_000_000_000,
    )
    .expect("empty registry should be evaluable");

    assert_eq!(
        report.version(),
        RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION
    );
    assert_eq!(report.evaluated_at_unix_ms(), 1_800_000_000_000);
    assert_eq!(report.total_stores(), 0);
    assert_eq!(report.valid_stores(), 0);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_exports(), 0);
    assert!(report.is_fully_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn evaluates_registered_empty_store() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let report = RetentionArchiveExportEvaluationExportRegistryEvaluator::evaluate(
        &registry,
        100,
    )
    .expect("registered empty store should be evaluable");

    assert_eq!(report.total_stores(), 1);
    assert_eq!(report.valid_stores(), 1);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_exports(), 0);
    assert!(report.is_fully_valid());

    let evaluation = &report.store_evaluations()[0];
    assert_eq!(evaluation.registry_name(), "primary");
    assert_eq!(evaluation.revision(), 1);
    assert_eq!(evaluation.export_count(), 0);
    assert!(evaluation.is_valid());
    assert_eq!(evaluation.error(), None);
}

#[test]
fn evaluation_tracks_registry_revision() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let report_before = RetentionArchiveExportEvaluationExportRegistryEvaluator::evaluate(
        &registry,
        100,
    )
    .unwrap();

    let replacement =
        veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_store::InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    registry.replace("primary", replacement).unwrap();

    let report_after = RetentionArchiveExportEvaluationExportRegistryEvaluator::evaluate(
        &registry,
        200,
    )
    .unwrap();

    assert_eq!(report_before.store_evaluations()[0].revision(), 1);
    assert_eq!(report_after.store_evaluations()[0].revision(), 2);
}

#[test]
fn collection_evaluation_rejects_empty_name() {
    let result = RetentionArchiveExportEvaluationExportStoreEvaluation::new(
        " ",
        1,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn collection_evaluation_rejects_zero_revision() {
    let result = RetentionArchiveExportEvaluationExportStoreEvaluation::new(
        "primary",
        0,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::InvalidRevision)
    ));
}

#[test]
fn collection_evaluation_rejects_inconsistent_valid_result() {
    let result = RetentionArchiveExportEvaluationExportStoreEvaluation::new(
        "primary",
        1,
        0,
        true,
        Some("unexpected error".to_owned()),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::InconsistentResult)
    ));
}

#[test]
fn collection_evaluation_rejects_invalid_result_without_error() {
    let result = RetentionArchiveExportEvaluationExportStoreEvaluation::new(
        "primary",
        1,
        0,
        false,
        None,
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::MissingError)
    ));
}

#[test]
fn report_rejects_unsupported_version() {
    let report = RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
        version: u32::MAX,
        evaluated_at_unix_ms: 1,
        total_stores: 0,
        valid_stores: 0,
        invalid_stores: 0,
        total_exports: 0,
        store_evaluations: Vec::new(),
    };

    assert!(matches!(
        report.validate(),
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::UnsupportedVersion(_))
    ));
}

#[test]
fn report_rejects_mismatched_store_counts() {
    let report = RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
        version: RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION,
        evaluated_at_unix_ms: 1,
        total_stores: 1,
        valid_stores: 1,
        invalid_stores: 0,
        total_exports: 0,
        store_evaluations: Vec::new(),
    };

    assert!(matches!(
        report.validate(),
        Err(RetentionArchiveExportEvaluationExportRegistryEvaluationError::CountMismatch)
    ));
}

#[test]
fn report_accepts_consistent_empty_result() {
    let report = RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
        version: RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION,
        evaluated_at_unix_ms: 42,
        total_stores: 0,
        valid_stores: 0,
        invalid_stores: 0,
        total_exports: 0,
        store_evaluations: Vec::new(),
    };

    assert!(report.validate().is_ok());
    assert!(report.is_fully_valid());
}
