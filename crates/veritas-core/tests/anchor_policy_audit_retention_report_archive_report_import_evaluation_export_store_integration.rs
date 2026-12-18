use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export::{
    RetentionArchiveReportImportEvaluationExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_store::{
    InMemoryRetentionArchiveReportImportEvaluationExportStore,
    RetentionArchiveReportImportEvaluationExportStore,
    RetentionArchiveReportImportEvaluationExportStoreError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluator::{
    RetentionArchiveReportImportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_registry::{
    RetentionArchiveEvaluationReportImportRegistry,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_export::{
    RetentionArchiveEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report::{
    RetentionArchiveEvaluationReport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_evaluator::{
    RetentionArchiveReportCollectionEvaluation,
};
use veritas_core::anchor_policy_audit_retention_report_archive_registry::{
    RetentionArchiveReportArchiveRegistry,
};

fn create_import(
    imported_at: u64,
) -> RetentionArchiveEvaluationReportImport {
    let mut registry = RetentionArchiveReportArchiveRegistry::new();
    registry.register("primary").unwrap();

    let evaluation = RetentionArchiveReportCollectionEvaluation::evaluate(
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

    RetentionArchiveEvaluationReportImport::create(export, imported_at)
        .unwrap()
}

fn create_export() -> RetentionArchiveReportImportEvaluationExport {
    let mut registry = RetentionArchiveEvaluationReportImportRegistry::new();
    registry.register("primary").unwrap();

    registry
        .get_mut("primary")
        .unwrap()
        .store_mut()
        .insert("import-1", create_import(4_000))
        .unwrap();

    let report = RetentionArchiveReportImportEvaluator::evaluate(
        &registry,
        "primary",
        5_000,
    )
    .unwrap();

    RetentionArchiveReportImportEvaluationExport::create(report, 6_000)
        .unwrap()
}

#[test]
fn creates_empty_store() {
    let store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn inserts_and_retrieves_export() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-1", create_export()).unwrap();

    assert_eq!(store.len(), 1);
    assert!(store.contains("export-1"));
    assert_eq!(
        store.get("export-1").unwrap().exported_at_unix_ms(),
        6_000
    );
}

#[test]
fn rejects_empty_identifier() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    let result = store.insert(" ", create_export());

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportStoreError::EmptyIdentifier)
    ));
}

#[test]
fn rejects_duplicate_identifier() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-1", create_export()).unwrap();

    let result = store.insert("export-1", create_export());

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportStoreError::DuplicateIdentifier(id))
            if id == "export-1"
    ));

    assert_eq!(store.len(), 1);
}

#[test]
fn removes_export() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-1", create_export()).unwrap();

    let removed = store.remove("export-1");

    assert!(removed.is_some());
    assert!(store.is_empty());
}

#[test]
fn removing_unknown_identifier_returns_none() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    assert!(store.remove("unknown").is_none());
}

#[test]
fn returns_sorted_identifiers() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-c", create_export()).unwrap();
    store.insert("export-a", create_export()).unwrap();
    store.insert("export-b", create_export()).unwrap();

    assert_eq!(
        store.export_ids(),
        vec!["export-a", "export-b", "export-c"]
    );
}

#[test]
fn iterates_over_all_exports() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-a", create_export()).unwrap();
    store.insert("export-b", create_export()).unwrap();

    assert_eq!(store.iter().count(), 2);
}

#[test]
fn clears_all_exports() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-a", create_export()).unwrap();
    store.insert("export-b", create_export()).unwrap();

    store.clear();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn constructs_store_from_exports() {
    let store = InMemoryRetentionArchiveReportImportEvaluationExportStore::from_exports(
        vec![
            ("export-a".to_owned(), create_export()),
            ("export-b".to_owned(), create_export()),
        ],
    )
    .unwrap();

    assert_eq!(store.len(), 2);
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_duplicate_identifiers_during_construction() {
    let result = InMemoryRetentionArchiveReportImportEvaluationExportStore::from_exports(
        vec![
            ("same".to_owned(), create_export()),
            ("same".to_owned(), create_export()),
        ],
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportStoreError::DuplicateIdentifier(id))
            if id == "same"
    ));
}

#[test]
fn mutable_lookup_updates_stored_export() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-1", create_export()).unwrap();

    let export = store.get_mut("export-1").unwrap();

    assert_eq!(export.registry_name(), "primary");
    assert!(export.validate().is_ok());
}

#[test]
fn validates_store_contents() {
    let mut store = InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    store.insert("export-1", create_export()).unwrap();

    assert!(store.validate().is_ok());
}
