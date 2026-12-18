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
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_registry::{
    RetentionArchiveEvaluationReportImportRegistry,
    RetentionArchiveEvaluationReportImportRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_store::{
    InMemoryRetentionArchiveEvaluationReportImportStore,
    RetentionArchiveEvaluationReportImportStore,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
};

fn sample_import() -> RetentionArchiveEvaluationReportImport {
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

    let export =
        RetentionArchiveEvaluationReportExport::create(report, 3_000)
            .unwrap();

    RetentionArchiveEvaluationReportImport::create(export, 4_000).unwrap()
}

fn sample_store() -> InMemoryRetentionArchiveEvaluationReportImportStore {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store
        .insert("import-1".to_owned(), sample_import())
        .unwrap();

    store
}

#[test]
fn registry_registers_empty_store() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    assert_eq!(registry.register("primary").unwrap(), 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("primary").unwrap().store().is_empty());
}

#[test]
fn registry_rejects_empty_name() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    assert!(matches!(
        registry.register("  "),
        Err(RetentionArchiveEvaluationReportImportRegistryError::EmptyName)
    ));
}

#[test]
fn registry_rejects_duplicate_name() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("primary").unwrap();

    assert!(matches!(
        registry.register("primary"),
        Err(
            RetentionArchiveEvaluationReportImportRegistryError::AlreadyRegistered(
                name
            )
        ) if name == "primary"
    ));
}

#[test]
fn registry_replaces_store_and_increments_revision() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("primary").unwrap();

    let revision = registry
        .replace("primary", sample_store())
        .unwrap();

    assert_eq!(revision, 2);

    let entry = registry.get("primary").unwrap();
    assert_eq!(entry.revision(), 2);
    assert_eq!(entry.store().len(), 1);
}

#[test]
fn registry_rejects_replacement_of_unknown_name() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    assert!(matches!(
        registry.replace("missing", sample_store()),
        Err(RetentionArchiveEvaluationReportImportRegistryError::NotFound(
            name
        )) if name == "missing"
    ));
}

#[test]
fn registry_removes_registered_store() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("primary").unwrap();

    assert!(registry.remove("primary").is_some());
    assert!(registry.is_empty());
    assert!(registry.get("primary").is_none());
}

#[test]
fn registry_returns_names_in_sorted_order() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("zeta").unwrap();
    registry.register("alpha").unwrap();

    assert_eq!(
        registry.names(),
        vec!["alpha".to_owned(), "zeta".to_owned()]
    );
}

#[test]
fn registry_validates_registered_stores() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("primary").unwrap();
    registry.replace("primary", sample_store()).unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn registry_exposes_mutable_store_access() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get_mut("primary").unwrap();

    entry
        .store_mut()
        .insert("import-1".to_owned(), sample_import())
        .unwrap();

    assert_eq!(entry.store().len(), 1);
    assert!(registry.validate().is_ok());
}

#[test]
fn registry_entries_iterator_matches_registered_count() {
    let mut registry =
        RetentionArchiveEvaluationReportImportRegistry::new();

    registry.register("first").unwrap();
    registry.register("second").unwrap();

    assert_eq!(registry.entries().count(), 2);
}
