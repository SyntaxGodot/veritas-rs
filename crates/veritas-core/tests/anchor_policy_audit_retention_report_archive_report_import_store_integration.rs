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
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_store::{
    InMemoryRetentionArchiveEvaluationReportImportStore,
    RetentionArchiveEvaluationReportImportStore,
    RetentionArchiveEvaluationReportImportStoreError,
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

#[test]
fn store_inserts_and_retrieves_import() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    let imported = sample_import();
    store.insert("import-1".to_owned(), imported.clone()).unwrap();

    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    assert_eq!(store.get("import-1"), Some(&imported));
    assert!(store.contains("import-1"));
}

#[test]
fn store_rejects_empty_identifier() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    let result = store.insert("   ".to_owned(), sample_import());

    assert!(matches!(
        result,
        Err(RetentionArchiveEvaluationReportImportStoreError::EmptyIdentifier)
    ));
}

#[test]
fn store_rejects_duplicate_identifier() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store
        .insert("import-1".to_owned(), sample_import())
        .unwrap();

    let result = store.insert("import-1".to_owned(), sample_import());

    assert!(matches!(
        result,
        Err(
            RetentionArchiveEvaluationReportImportStoreError::DuplicateIdentifier(
                id
            )
        ) if id == "import-1"
    ));
}

#[test]
fn store_removes_import() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store
        .insert("import-1".to_owned(), sample_import())
        .unwrap();

    let removed = store.remove("import-1");

    assert!(removed.is_some());
    assert!(store.is_empty());
    assert!(store.get("import-1").is_none());
}

#[test]
fn store_lists_identifiers_in_sorted_order() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store.insert("import-b".to_owned(), sample_import()).unwrap();
    store.insert("import-a".to_owned(), sample_import()).unwrap();

    assert_eq!(
        store.import_ids(),
        vec!["import-a".to_owned(), "import-b".to_owned()]
    );
}

#[test]
fn store_validates_all_imports() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store.insert("import-1".to_owned(), sample_import()).unwrap();
    store.insert("import-2".to_owned(), sample_import()).unwrap();

    assert_eq!(store.len(), 2);
    assert!(store.validate().is_ok());
}

#[test]
fn store_builds_from_import_collection() {
    let store =
        InMemoryRetentionArchiveEvaluationReportImportStore::from_imports(
            vec![
                ("first".to_owned(), sample_import()),
                ("second".to_owned(), sample_import()),
            ],
        )
        .unwrap();

    assert_eq!(store.len(), 2);
    assert!(store.contains("first"));
    assert!(store.contains("second"));
    assert!(store.validate().is_ok());
}

#[test]
fn store_rejects_duplicate_ids_during_bulk_creation() {
    let result =
        InMemoryRetentionArchiveEvaluationReportImportStore::from_imports(
            vec![
                ("same".to_owned(), sample_import()),
                ("same".to_owned(), sample_import()),
            ],
        );

    assert!(matches!(
        result,
        Err(
            RetentionArchiveEvaluationReportImportStoreError::DuplicateIdentifier(
                id
            )
        ) if id == "same"
    ));
}

#[test]
fn store_clear_removes_every_import() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store.insert("first".to_owned(), sample_import()).unwrap();
    store.insert("second".to_owned(), sample_import()).unwrap();

    store.clear();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn store_iterator_exposes_stored_imports() {
    let mut store =
        InMemoryRetentionArchiveEvaluationReportImportStore::new();

    store.insert("import-1".to_owned(), sample_import()).unwrap();

    let entries: Vec<_> = store.iter().collect();

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "import-1");
}
