#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_evaluator::{
    EvaluationExportArchiveRegistryEvaluationError,
    EvaluationExportArchiveRegistryEvaluationReport,
    EvaluationExportArchiveRegistryEvaluator,
    EvaluationExportArchiveStoreEvaluation,
    EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_registry::EvaluationExportArchiveRegistry;

#[test]
fn evaluates_empty_registry() {
    let registry = EvaluationExportArchiveRegistry::new();

    let report = EvaluationExportArchiveRegistryEvaluator::evaluate(
        &registry,
        1_800_000_000_000,
    )
    .unwrap();

    assert_eq!(
        report.version(),
        EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION
    );
    assert_eq!(report.evaluated_at_unix_ms(), 1_800_000_000_000);
    assert_eq!(report.total_stores(), 0);
    assert_eq!(report.valid_stores(), 0);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_archives(), 0);
    assert!(report.is_fully_valid());
    assert!(report.validate().is_ok());
}

#[test]
fn evaluates_registered_empty_store() {
    let mut registry = EvaluationExportArchiveRegistry::new();
    registry.register("primary").unwrap();

    let report =
        EvaluationExportArchiveRegistryEvaluator::evaluate(&registry, 100).unwrap();

    assert_eq!(report.total_stores(), 1);
    assert_eq!(report.valid_stores(), 1);
    assert_eq!(report.invalid_stores(), 0);
    assert_eq!(report.total_archives(), 0);

    let evaluation = &report.store_evaluations()[0];
    assert_eq!(evaluation.registry_name(), "primary");
    assert_eq!(evaluation.revision(), 1);
    assert_eq!(evaluation.archive_count(), 0);
    assert!(evaluation.is_valid());
    assert_eq!(evaluation.error(), None);
}

#[test]
fn evaluation_reflects_registry_revision() {
    let mut registry = EvaluationExportArchiveRegistry::new();
    registry.register("primary").unwrap();

    let before =
        EvaluationExportArchiveRegistryEvaluator::evaluate(&registry, 100).unwrap();

    registry
        .replace(
            "primary",
            veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_store::InMemoryEvaluationExportArchiveStore::new(),
        )
        .unwrap();

    let after =
        EvaluationExportArchiveRegistryEvaluator::evaluate(&registry, 200).unwrap();

    assert_eq!(before.store_evaluations()[0].revision(), 1);
    assert_eq!(after.store_evaluations()[0].revision(), 2);
}

#[test]
fn rejects_empty_registry_name() {
    let result = EvaluationExportArchiveStoreEvaluation::new(
        " ",
        1,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryEvaluationError::EmptyRegistryName)
    ));
}

#[test]
fn rejects_zero_revision() {
    let result = EvaluationExportArchiveStoreEvaluation::new(
        "primary",
        0,
        0,
        true,
        None,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryEvaluationError::InvalidRevision)
    ));
}

#[test]
fn rejects_valid_result_with_error() {
    let result = EvaluationExportArchiveStoreEvaluation::new(
        "primary",
        1,
        0,
        true,
        Some("unexpected error".to_owned()),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryEvaluationError::InconsistentResult)
    ));
}

#[test]
fn rejects_invalid_result_without_error() {
    let result = EvaluationExportArchiveStoreEvaluation::new(
        "primary",
        1,
        0,
        false,
        None,
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryEvaluationError::MissingError)
    ));
}

#[test]
fn report_rejects_unsupported_version() {
    let report = EvaluationExportArchiveRegistryEvaluationReport {
        version: u32::MAX,
        evaluated_at_unix_ms: 1,
        total_stores: 0,
        valid_stores: 0,
        invalid_stores: 0,
        total_archives: 0,
        store_evaluations: Vec::new(),
    };

    assert!(matches!(
        report.validate(),
        Err(EvaluationExportArchiveRegistryEvaluationError::UnsupportedVersion(_))
    ));
}

#[test]
fn report_rejects_mismatched_counts() {
    let report = EvaluationExportArchiveRegistryEvaluationReport {
        version: EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION,
        evaluated_at_unix_ms: 1,
        total_stores: 1,
        valid_stores: 1,
        invalid_stores: 0,
        total_archives: 0,
        store_evaluations: Vec::new(),
    };

    assert!(matches!(
        report.validate(),
        Err(EvaluationExportArchiveRegistryEvaluationError::CountMismatch)
    ));
}

#[test]
fn report_accepts_consistent_empty_result() {
    let report = EvaluationExportArchiveRegistryEvaluationReport {
        version: EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION,
        evaluated_at_unix_ms: 42,
        total_stores: 0,
        valid_stores: 0,
        invalid_stores: 0,
        total_archives: 0,
        store_evaluations: Vec::new(),
    };

    assert!(report.validate().is_ok());
    assert!(report.is_fully_valid());
}
