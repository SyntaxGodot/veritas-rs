use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
    RetentionArchiveExportEvaluationReportExportArchiveStore,
    RetentionArchiveExportEvaluationReportExportArchiveStoreError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_evaluator::{
    RetentionArchiveExportEvaluationReportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
};

fn create_archive(
    id: &str,
    timestamp: u64,
) -> RetentionArchiveExportEvaluationReportExportArchive {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            timestamp,
        )
        .unwrap();

    let export =
        RetentionArchiveExportEvaluationReportExport::create(
            report,
            timestamp + 1,
        )
        .unwrap();

    RetentionArchiveExportEvaluationReportExportArchive::create(
        id,
        export,
        timestamp + 2,
    )
    .unwrap()
}

#[test]
fn creates_empty_store() {
    let store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn inserts_valid_archive() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("entry-1".into(), create_archive("archive-1", 100))
        .unwrap();

    assert_eq!(store.len(), 1);
    assert!(store.contains("entry-1"));
}

#[test]
fn retrieves_inserted_archive() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("entry-2".into(), create_archive("archive-2", 200))
        .unwrap();

    let archive = store.get("entry-2").unwrap();

    assert_eq!(archive.archive_id(), "archive-2");
    assert_eq!(archive.archived_at_unix_ms(), 202);
}

#[test]
fn rejects_empty_identifier() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    let result = store.insert(
        " ".into(),
        create_archive("archive-3", 300),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveStoreError::EmptyIdentifier)
    ));
    assert!(store.is_empty());
}

#[test]
fn rejects_duplicate_identifier() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("duplicate".into(), create_archive("archive-4", 400))
        .unwrap();

    let result = store.insert(
        "duplicate".into(),
        create_archive("archive-5", 500),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveStoreError::DuplicateIdentifier(_))
    ));

    assert_eq!(store.len(), 1);
}

#[test]
fn removes_existing_archive() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("remove-me".into(), create_archive("archive-6", 600))
        .unwrap();

    let removed = store.remove("remove-me");

    assert!(removed.is_some());
    assert!(store.is_empty());
}

#[test]
fn returns_none_when_removing_missing_archive() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    assert!(store.remove("missing").is_none());
}

#[test]
fn returns_archive_ids_in_sorted_order() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("zeta".into(), create_archive("archive-z", 700))
        .unwrap();
    store
        .insert("alpha".into(), create_archive("archive-a", 800))
        .unwrap();
    store
        .insert("middle".into(), create_archive("archive-m", 900))
        .unwrap();

    assert_eq!(
        store.archive_ids(),
        vec![
            "alpha".to_string(),
            "middle".to_string(),
            "zeta".to_string()
        ]
    );
}

#[test]
fn clears_all_archives() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("one".into(), create_archive("archive-one", 1_000))
        .unwrap();
    store
        .insert("two".into(), create_archive("archive-two", 1_100))
        .unwrap();

    store.clear();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
}

#[test]
fn builds_store_from_archives() {
    let store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::from_archives(
            vec![
                ("first".into(), create_archive("archive-first", 1_200)),
                ("second".into(), create_archive("archive-second", 1_300)),
            ],
        )
        .unwrap();

    assert_eq!(store.len(), 2);
    assert!(store.contains("first"));
    assert!(store.contains("second"));
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_duplicate_ids_during_bulk_construction() {
    let result =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::from_archives(
            vec![
                ("same".into(), create_archive("archive-one", 1_400)),
                ("same".into(), create_archive("archive-two", 1_500)),
            ],
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveStoreError::DuplicateIdentifier(_))
    ));
}

#[test]
fn iterates_over_all_archives() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("one".into(), create_archive("archive-one", 1_600))
        .unwrap();
    store
        .insert("two".into(), create_archive("archive-two", 1_700))
        .unwrap();

    assert_eq!(store.iter().count(), 2);
}

#[test]
fn validates_store_after_removal() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    store
        .insert("one".into(), create_archive("archive-one", 1_800))
        .unwrap();
    store
        .insert("two".into(), create_archive("archive-two", 1_900))
        .unwrap();

    assert!(store.validate().is_ok());

    store.remove("one");

    assert!(store.validate().is_ok());
}
