use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportStore,
    RetentionArchiveExportEvaluationReportExportStore,
    RetentionArchiveExportEvaluationReportExportStoreError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluator::{
    RetentionArchiveReportImportEvaluationExportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_registry::{
    RetentionArchiveReportImportEvaluationExportRegistry,
};

fn create_export(timestamp: u64) -> RetentionArchiveExportEvaluationReportExport {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let report =
        RetentionArchiveReportImportEvaluationExportEvaluator::evaluate(
            &registry,
            timestamp,
        )
        .unwrap();

    RetentionArchiveExportEvaluationReportExport::create(
        report,
        timestamp + 1,
    )
    .unwrap()
}

#[test]
fn creates_empty_store() {
    let store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn inserts_valid_export() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    assert!(store.insert("export-1".into(), create_export(100)).is_ok());
    assert_eq!(store.len(), 1);
    assert!(store.contains("export-1"));
}

#[test]
fn retrieves_inserted_export() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    let export = create_export(200);
    let expected_timestamp = export.exported_at_unix_ms();

    store.insert("export-2".into(), export).unwrap();

    assert_eq!(
        store.get("export-2").unwrap().exported_at_unix_ms(),
        expected_timestamp
    );
}

#[test]
fn rejects_empty_identifier() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    let result = store.insert("   ".into(), create_export(300));

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportStoreError::EmptyIdentifier)
    ));
    assert!(store.is_empty());
}

#[test]
fn rejects_duplicate_identifier() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("duplicate".into(), create_export(400)).unwrap();

    let result = store.insert("duplicate".into(), create_export(500));

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportStoreError::DuplicateIdentifier(_))
    ));
    assert_eq!(store.len(), 1);
}

#[test]
fn removes_existing_export() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("remove-me".into(), create_export(600)).unwrap();

    assert!(store.remove("remove-me").is_some());
    assert!(store.is_empty());
}

#[test]
fn removing_missing_export_returns_none() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    assert!(store.remove("missing").is_none());
}

#[test]
fn returns_identifiers_in_sorted_order() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("zeta".into(), create_export(700)).unwrap();
    store.insert("alpha".into(), create_export(800)).unwrap();
    store.insert("middle".into(), create_export(900)).unwrap();

    assert_eq!(
        store.export_ids(),
        vec![
            "alpha".to_string(),
            "middle".to_string(),
            "zeta".to_string()
        ]
    );
}

#[test]
fn clears_all_exports() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("one".into(), create_export(1_000)).unwrap();
    store.insert("two".into(), create_export(1_100)).unwrap();

    store.clear();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn constructs_store_from_exports() {
    let store = InMemoryRetentionArchiveExportEvaluationReportExportStore::from_exports(
        vec![
            ("first".into(), create_export(1_200)),
            ("second".into(), create_export(1_300)),
        ],
    )
    .unwrap();

    assert_eq!(store.len(), 2);
    assert!(store.contains("first"));
    assert!(store.contains("second"));
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_duplicate_identifiers_during_bulk_construction() {
    let result = InMemoryRetentionArchiveExportEvaluationReportExportStore::from_exports(
        vec![
            ("same".into(), create_export(1_400)),
            ("same".into(), create_export(1_500)),
        ],
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportStoreError::DuplicateIdentifier(_))
    ));
}

#[test]
fn iterates_over_all_entries() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("one".into(), create_export(1_600)).unwrap();
    store.insert("two".into(), create_export(1_700)).unwrap();

    assert_eq!(store.iter().count(), 2);
}

#[test]
fn validates_store_after_insertions_and_removals() {
    let mut store = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    store.insert("one".into(), create_export(1_800)).unwrap();
    store.insert("two".into(), create_export(1_900)).unwrap();

    assert!(store.validate().is_ok());

    store.remove("one");

    assert!(store.validate().is_ok());
}
