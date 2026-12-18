use veritas_core::anchor_policy_audit_retention_report_archive_evaluator::RetentionArchiveCollectionEvaluation;
use veritas_core::anchor_policy_audit_retention_report_archive_registry::AnchorPolicyAuditRetentionReportArchiveRegistry;
use veritas_core::anchor_policy_audit_retention_report_archive_report::RetentionArchiveEvaluationReport;
use veritas_core::anchor_policy_audit_retention_report_archive_report_store::{
    InMemoryRetentionArchiveEvaluationReportStore,
    RetentionArchiveEvaluationReportStore,
    RetentionArchiveEvaluationReportStoreError,
};

fn create_report(
    collection_name: &str,
    timestamp: u64,
) -> RetentionArchiveEvaluationReport {
    let registry = AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    let evaluation = RetentionArchiveCollectionEvaluation::evaluate(
        &registry,
        collection_name,
        timestamp,
    )
    .expect("evaluation should succeed");

    RetentionArchiveEvaluationReport::create(
        vec![evaluation],
        timestamp + 1,
    )
    .expect("report should be created")
}

#[test]
fn inserts_and_retrieves_report() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();
    let report = create_report("primary", 1_000);

    store
        .insert("report-001".to_owned(), report.clone())
        .expect("insertion should succeed");

    let stored = store.get("report-001").expect("report should exist");

    assert_eq!(stored, &report);
    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
}

#[test]
fn rejects_duplicate_identifiers() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    store
        .insert("report-001".to_owned(), create_report("primary", 1_000))
        .expect("first insertion should succeed");

    let result = store.insert(
        "report-001".to_owned(),
        create_report("secondary", 2_000),
    );

    assert_eq!(
        result,
        Err(
            RetentionArchiveEvaluationReportStoreError::DuplicateIdentifier(
                "report-001".to_owned()
            )
        )
    );

    assert_eq!(store.len(), 1);
}

#[test]
fn rejects_empty_identifiers() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    let result = store.insert(
        "   ".to_owned(),
        create_report("primary", 1_000),
    );

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportStoreError::EmptyIdentifier)
    );
}

#[test]
fn removes_existing_report() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();
    let report = create_report("primary", 1_000);

    store
        .insert("report-001".to_owned(), report.clone())
        .expect("insertion should succeed");

    let removed = store
        .remove("report-001")
        .expect("removal should succeed");

    assert_eq!(removed, report);
    assert!(store.is_empty());
}

#[test]
fn rejects_removal_of_missing_report() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    let result = store.remove("missing");

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportStoreError::NotFound(
            "missing".to_owned()
        ))
    );
}

#[test]
fn lists_report_identifiers_in_sorted_order() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    store
        .insert("report-b".to_owned(), create_report("beta", 1_000))
        .expect("insertion should succeed");

    store
        .insert("report-a".to_owned(), create_report("alpha", 2_000))
        .expect("insertion should succeed");

    assert_eq!(
        store.report_ids(),
        vec!["report-a", "report-b"]
    );
}

#[test]
fn constructs_store_from_report_collection() {
    let store = InMemoryRetentionArchiveEvaluationReportStore::from_reports(
        vec![
            ("report-a".to_owned(), create_report("alpha", 1_000)),
            ("report-b".to_owned(), create_report("beta", 2_000)),
        ],
    )
    .expect("store construction should succeed");

    assert_eq!(store.len(), 2);
    assert!(store.validate().is_ok());
}

#[test]
fn rejects_duplicate_ids_during_bulk_construction() {
    let result = InMemoryRetentionArchiveEvaluationReportStore::from_reports(
        vec![
            ("duplicate".to_owned(), create_report("alpha", 1_000)),
            ("duplicate".to_owned(), create_report("beta", 2_000)),
        ],
    );

    assert!(matches!(
        result,
        Err(
            RetentionArchiveEvaluationReportStoreError::DuplicateIdentifier(_)
        )
    ));
}

#[test]
fn supports_clear_operation() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    store
        .insert("report-a".to_owned(), create_report("alpha", 1_000))
        .expect("insertion should succeed");

    store.clear();

    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert!(store.validate().is_ok());
}

#[test]
fn iterates_over_stored_reports() {
    let mut store = InMemoryRetentionArchiveEvaluationReportStore::new();

    store
        .insert("report-a".to_owned(), create_report("alpha", 1_000))
        .expect("insertion should succeed");

    store
        .insert("report-b".to_owned(), create_report("beta", 2_000))
        .expect("insertion should succeed");

    let entries: Vec<_> = store.iter().collect();

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, "report-a");
    assert_eq!(entries[1].0, "report-b");
}
