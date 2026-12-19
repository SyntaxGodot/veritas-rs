#![forbid(unsafe_code)]

use serde_json::json;

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    EvaluationExportRegistrySnapshot,
    RetentionArchiveInterchangeEvaluationExportArchive,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_store::{
    EvaluationExportArchiveStore,
    EvaluationExportArchiveStoreError,
    InMemoryEvaluationExportArchiveStore,
};

fn make_archive(
    archive_id: &str,
) -> RetentionArchiveInterchangeEvaluationExportArchive {
    let snapshot: EvaluationExportRegistrySnapshot =
        serde_json::from_value(json!({
            "version": 1,
            "evaluated_at_unix_ms": 1_800_000_000_000_u64,
            "total_stores": 0,
            "valid_stores": 0,
            "invalid_stores": 0,
            "total_exports": 0,
            "store_evaluations": []
        }))
        .expect("snapshot fixture should deserialize");

    RetentionArchiveInterchangeEvaluationExportArchive::from_snapshot(
        archive_id,
        1_800_000_000_100,
        snapshot,
    )
    .expect("archive fixture should be valid")
}

#[test]
fn creates_empty_store() {
    let store = InMemoryEvaluationExportArchiveStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn inserts_and_retrieves_archive() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();
    let archive = make_archive("archive-001");

    store.insert(archive.clone()).unwrap();

    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    assert_eq!(store.get("archive-001"), Some(&archive));
}

#[test]
fn rejects_duplicate_archive_identifier() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    store.insert(make_archive("duplicate")).unwrap();

    let result = store.insert(make_archive("duplicate"));

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveStoreError::DuplicateArchiveId(id))
            if id == "duplicate"
    ));

    assert_eq!(store.len(), 1);
}

#[test]
fn removes_archive() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    store.insert(make_archive("archive-remove")).unwrap();

    let removed = store.remove("archive-remove");

    assert!(removed.is_some());
    assert!(store.get("archive-remove").is_none());
    assert!(store.is_empty());
}

#[test]
fn removing_unknown_identifier_returns_none() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    assert!(store.remove("missing").is_none());
}

#[test]
fn archive_identifiers_are_deterministically_ordered() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    store.insert(make_archive("archive-c")).unwrap();
    store.insert(make_archive("archive-a")).unwrap();
    store.insert(make_archive("archive-b")).unwrap();

    let ids: Vec<&str> = store.archive_ids().collect();

    assert_eq!(
        ids,
        vec!["archive-a", "archive-b", "archive-c"]
    );
}

#[test]
fn validates_all_stored_archives() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    store.insert(make_archive("archive-valid-1")).unwrap();
    store.insert(make_archive("archive-valid-2")).unwrap();

    assert!(store.validate().is_ok());
}

#[test]
fn trait_and_inherent_methods_are_consistent() {
    let mut store = InMemoryEvaluationExportArchiveStore::new();

    store.insert(make_archive("archive-trait")).unwrap();

    let trait_store: &dyn EvaluationExportArchiveStore = &store;

    assert_eq!(trait_store.len(), store.len());
    assert_eq!(trait_store.is_empty(), store.is_empty());
    assert_eq!(
        trait_store.get("archive-trait"),
        store.get("archive-trait")
    );
    assert!(trait_store.validate().is_ok());
}
