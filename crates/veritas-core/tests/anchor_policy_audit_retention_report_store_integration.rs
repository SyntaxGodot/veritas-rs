use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionPolicy,
};
use veritas_core::anchor_policy_audit_retention_evaluator::{
    AnchorPolicyAuditRetentionEvaluator,
};
use veritas_core::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
};
use veritas_core::anchor_policy_audit_retention_report::{
    AnchorPolicyAuditRetentionReport,
};
use veritas_core::anchor_policy_audit_retention_report_store::{
    AnchorPolicyAuditRetentionReportStore,
    InMemoryAnchorPolicyAuditRetentionReportStore,
    RetentionReportStoreError,
};

fn create_report(
    archive_id: &str,
) -> AnchorPolicyAuditRetentionReport {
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
        archive_id,
        10_000,
        10_600,
        true,
    )
    .expect("evaluation succeeds");

    AnchorPolicyAuditRetentionReport::create(
        vec![record],
        20_000,
    )
    .expect("report creation succeeds")
}

#[test]
fn new_store_is_empty() {
    let store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn insert_and_retrieve_report() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();
    let report = create_report("archive-001");

    store
        .insert("report-001".to_owned(), report.clone())
        .expect("insertion succeeds");

    let retrieved = store
        .get("report-001")
        .expect("report exists");

    assert_eq!(retrieved, &report);
    assert_eq!(store.len(), 1);
}

#[test]
fn duplicate_report_id_is_rejected() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    store
        .insert(
            "report-001".to_owned(),
            create_report("archive-001"),
        )
        .expect("first insertion succeeds");

    let result = store.insert(
        "report-001".to_owned(),
        create_report("archive-002"),
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportStoreError::DuplicateReport(
            "report-001".to_owned()
        )
    );
}

#[test]
fn empty_report_id_is_rejected() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    let result = store.insert(
        " ".to_owned(),
        create_report("archive-001"),
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionReportStoreError::EmptyReportId
    );
}

#[test]
fn missing_report_returns_not_found() {
    let store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    let result = store.get("missing");

    assert_eq!(
        result.unwrap_err(),
        RetentionReportStoreError::ReportNotFound(
            "missing".to_owned()
        )
    );
}

#[test]
fn remove_report_updates_store() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    store
        .insert(
            "report-001".to_owned(),
            create_report("archive-001"),
        )
        .expect("insertion succeeds");

    let removed = store
        .remove("report-001")
        .expect("removal succeeds");

    assert_eq!(removed.records()[0].archive_id(), "archive-001");
    assert!(store.is_empty());
}

#[test]
fn removing_missing_report_returns_not_found() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    let result = store.remove("missing");

    assert_eq!(
        result.unwrap_err(),
        RetentionReportStoreError::ReportNotFound(
            "missing".to_owned()
        )
    );
}

#[test]
fn report_ids_are_sorted() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    store
        .insert(
            "zeta".to_owned(),
            create_report("archive-zeta"),
        )
        .expect("insertion succeeds");

    store
        .insert(
            "alpha".to_owned(),
            create_report("archive-alpha"),
        )
        .expect("insertion succeeds");

    assert_eq!(store.report_ids(), vec!["alpha", "zeta"]);
}

#[test]
fn store_validation_succeeds_after_insertions() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    store
        .insert(
            "report-001".to_owned(),
            create_report("archive-001"),
        )
        .expect("insertion succeeds");

    store
        .insert(
            "report-002".to_owned(),
            create_report("archive-002"),
        )
        .expect("insertion succeeds");

    assert_eq!(store.len(), 2);
    assert!(store.validate().is_ok());
}

#[test]
fn report_remains_valid_after_retrieval() {
    let mut store = InMemoryAnchorPolicyAuditRetentionReportStore::new();

    store
        .insert(
            "report-001".to_owned(),
            create_report("archive-001"),
        )
        .expect("insertion succeeds");

    assert!(
        store
            .get("report-001")
            .expect("report exists")
            .validate()
            .is_ok()
    );
}
