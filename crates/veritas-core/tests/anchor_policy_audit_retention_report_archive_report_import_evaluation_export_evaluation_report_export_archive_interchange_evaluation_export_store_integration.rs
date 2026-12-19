#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluator::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError,
};

fn make_export(
    timestamp: u64,
) -> RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport {
    let report =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
            evaluated_at_unix_ms: timestamp,
            total_collections: 0,
            valid_collections: 0,
            invalid_collections: 0,
            total_entries: 0,
            collection_evaluations: Vec::new(),
        };

    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport::create(
        report,
        timestamp + 1,
    )
    .expect("valid report should produce an export")
}

#[test]
fn inserts_and_retrieves_export() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store
        .insert("export-1".to_owned(), make_export(100))
        .expect("insertion should succeed");

    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    assert!(store.contains("export-1"));
    assert!(store.get("export-1").is_some());
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_empty_identifier() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    let result = store.insert(" ".to_owned(), make_export(100));

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::EmptyIdentifier)
    ));
}

#[test]
fn rejects_duplicate_identifier() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store
        .insert("export-1".to_owned(), make_export(100))
        .expect("first insertion should succeed");

    let result = store.insert("export-1".to_owned(), make_export(200));

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::DuplicateIdentifier(id))
            if id == "export-1"
    ));

    assert_eq!(store.len(), 1);
}

#[test]
fn removes_export() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store
        .insert("export-1".to_owned(), make_export(100))
        .expect("insertion should succeed");

    assert!(store.remove("export-1").is_some());
    assert!(store.get("export-1").is_none());
    assert!(store.is_empty());
}

#[test]
fn returns_sorted_export_identifiers() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store.insert("zeta".to_owned(), make_export(100)).unwrap();
    store.insert("alpha".to_owned(), make_export(200)).unwrap();
    store.insert("middle".to_owned(), make_export(300)).unwrap();

    assert_eq!(
        store.export_ids(),
        vec![
            "alpha".to_owned(),
            "middle".to_owned(),
            "zeta".to_owned()
        ]
    );
}

#[test]
fn constructs_store_from_exports() {
    let store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::from_exports(
            vec![
                ("first".to_owned(), make_export(100)),
                ("second".to_owned(), make_export(200)),
            ],
        )
        .expect("unique valid exports should be accepted");

    assert_eq!(store.len(), 2);
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_duplicate_identifiers_when_constructing_store() {
    let result =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::from_exports(
            vec![
                ("duplicate".to_owned(), make_export(100)),
                ("duplicate".to_owned(), make_export(200)),
            ],
        );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::DuplicateIdentifier(_))
    ));
}

#[test]
fn clears_all_exports() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store.insert("first".to_owned(), make_export(100)).unwrap();
    store.insert("second".to_owned(), make_export(200)).unwrap();

    store.clear();

    assert_eq!(store.len(), 0);
    assert!(store.is_empty());
    assert!(store.export_ids().is_empty());
}

#[test]
fn supports_mutable_export_access() {
    let mut store =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    store.insert("export-1".to_owned(), make_export(100)).unwrap();

    let export = store
        .get_mut("export-1")
        .expect("stored export should exist");

    assert_eq!(export.exported_at_unix_ms(), 101);
}
