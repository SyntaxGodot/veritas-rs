use veritas_core::anchor_policy_audit_retention::AnchorPolicyAuditRetentionPolicy;
use veritas_core::anchor_policy_audit_retention_evaluator::AnchorPolicyAuditRetentionEvaluator;
use veritas_core::anchor_policy_audit_retention_registry::AnchorPolicyAuditRetentionRegistry;
use veritas_core::anchor_policy_audit_retention_report::AnchorPolicyAuditRetentionReport;
use veritas_core::anchor_policy_audit_retention_report_export::AnchorPolicyAuditRetentionReportExport;
use veritas_core::anchor_policy_audit_retention_report_archive::{
    AnchorPolicyAuditRetentionReportArchive,
    RetentionReportArchiveMetadata,
};
use veritas_core::anchor_policy_audit_retention_report_archive_store::{
    AnchorPolicyAuditRetentionReportArchiveStore,
    InMemoryRetentionReportArchiveStore,
    RetentionReportArchiveStoreError,
};

fn create_archive(
    archive_id: &str,
) -> AnchorPolicyAuditRetentionReportArchive {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let policy = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        Some(5_000),
        true,
    )
    .expect("valid policy");

    registry
        .register("standard", policy)
        .expect("registration succeeds");

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "source-archive-001",
        10_000,
        10_600,
        true,
    )
    .expect("evaluation succeeds");

    let report = AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds");

    let export = AnchorPolicyAuditRetentionReportExport::create(
        report,
        30_000,
    )
    .expect("export creation succeeds");

    let metadata = RetentionReportArchiveMetadata::new(
        archive_id,
        40_000,
        "VERITAS-RS",
        "Archive store integration test",
    )
    .expect("metadata creation succeeds");

    AnchorPolicyAuditRetentionReportArchive::create(
        metadata,
        export,
    )
    .expect("archive creation succeeds")
}

#[test]
fn inserts_archive() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
}

#[test]
fn retrieves_archive_by_identifier() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    let archive = store
        .get("archive-001")
        .expect("archive should exist");

    assert_eq!(archive.metadata().archive_id(), "archive-001");
}

#[test]
fn rejects_duplicate_identifier() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("first insertion succeeds");

    let result = store.insert(create_archive("archive-001"));

    assert_eq!(
        result.unwrap_err(),
        RetentionReportArchiveStoreError::Duplicate(
            "archive-001".to_owned()
        )
    );

    assert_eq!(store.len(), 1);
}

#[test]
fn removes_archive() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    let removed = store.remove("archive-001");

    assert!(removed.is_some());
    assert!(store.is_empty());
}

#[test]
fn removing_unknown_identifier_returns_none() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    assert!(store.remove("missing").is_none());
}

#[test]
fn archive_ids_are_sorted() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-003"))
        .expect("insertion succeeds");

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    store
        .insert(create_archive("archive-002"))
        .expect("insertion succeeds");

    assert_eq!(
        store.archive_ids(),
        vec![
            "archive-001".to_owned(),
            "archive-002".to_owned(),
            "archive-003".to_owned(),
        ]
    );
}

#[test]
fn validates_all_stored_archives() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    store
        .insert(create_archive("archive-002"))
        .expect("insertion succeeds");

    assert!(store.validate().is_ok());
}

#[test]
fn empty_store_is_valid() {
    let store = InMemoryRetentionReportArchiveStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.archive_ids().is_empty());
    assert!(store.validate().is_ok());
}

#[test]
fn trait_and_inherent_methods_agree() {
    let mut store = InMemoryRetentionReportArchiveStore::new();

    store
        .insert(create_archive("archive-001"))
        .expect("insertion succeeds");

    let trait_count =
        AnchorPolicyAuditRetentionReportArchiveStore::len(&store);

    assert_eq!(trait_count, store.len());
}
