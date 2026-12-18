use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange::{
    RetentionArchiveExportEvaluationReportArchiveInterchange,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry,
    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_evaluator::{
    RetentionArchiveExportEvaluationReportEvaluator,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
};

fn create_interchange(
    archive_id: &str,
) -> RetentionArchiveExportEvaluationReportArchiveInterchange {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let report =
        RetentionArchiveExportEvaluationReportEvaluator::evaluate(
            &registry,
            10_000,
        )
        .unwrap();

    let export =
        RetentionArchiveExportEvaluationReportExport::create(
            report,
            10_001,
        )
        .unwrap();

    let archive =
        RetentionArchiveExportEvaluationReportExportArchive::create(
            archive_id,
            export,
            10_002,
        )
        .unwrap();

    RetentionArchiveExportEvaluationReportArchiveInterchange::new(archive)
        .unwrap()
}

#[test]
fn creates_empty_registry() {
    let registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_collection() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    assert_eq!(registry.register("production").unwrap(), 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("production").is_some());
}

#[test]
fn rejects_empty_collection_name() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    assert!(matches!(
        registry.register(" "),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::EmptyName)
    ));
}

#[test]
fn rejects_duplicate_collection() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    assert!(matches!(
        registry.register("production"),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::AlreadyRegistered(_))
    ));
}

#[test]
fn inserts_interchange_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    let revision = registry
        .insert(
            "production",
            "entry-1",
            create_interchange("archive-1"),
        )
        .unwrap();

    assert_eq!(revision, 2);

    let collection = registry.get("production").unwrap();

    assert_eq!(collection.len(), 1);
    assert!(collection.get("entry-1").is_some());
}

#[test]
fn rejects_empty_entry_identifier() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    assert!(matches!(
        registry.insert(
            "production",
            " ",
            create_interchange("archive-2"),
        ),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::EmptyIdentifier)
    ));
}

#[test]
fn rejects_duplicate_entry_identifier() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    registry
        .insert(
            "production",
            "duplicate",
            create_interchange("archive-3"),
        )
        .unwrap();

    assert!(matches!(
        registry.insert(
            "production",
            "duplicate",
            create_interchange("archive-4"),
        ),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::DuplicateIdentifier(_))
    ));

    assert_eq!(registry.get("production").unwrap().len(), 1);
}

#[test]
fn rejects_insert_into_unknown_collection() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    assert!(matches!(
        registry.insert(
            "missing",
            "entry",
            create_interchange("archive-5"),
        ),
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::NotFound(_))
    ));
}

#[test]
fn increments_revision_after_each_insertion() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    assert_eq!(
        registry
            .insert("production", "first", create_interchange("archive-6"))
            .unwrap(),
        2
    );

    assert_eq!(
        registry
            .insert("production", "second", create_interchange("archive-7"))
            .unwrap(),
        3
    );

    assert_eq!(
        registry.get("production").unwrap().revision(),
        3
    );
}

#[test]
fn retrieves_collection_entries_in_sorted_order() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    registry
        .insert("production", "zeta", create_interchange("archive-8"))
        .unwrap();
    registry
        .insert("production", "alpha", create_interchange("archive-9"))
        .unwrap();

    assert_eq!(
        registry.get("production").unwrap().ids(),
        vec!["alpha".to_string(), "zeta".to_string()]
    );
}

#[test]
fn removes_existing_entry_and_increments_revision() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    registry
        .insert("production", "entry", create_interchange("archive-10"))
        .unwrap();

    let removed = registry.remove("production", "entry").unwrap();

    assert!(removed.is_some());
    assert!(registry.get("production").unwrap().is_empty());
    assert_eq!(registry.get("production").unwrap().revision(), 3);
}

#[test]
fn returns_none_when_removing_missing_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    assert!(
        registry
            .remove("production", "missing")
            .unwrap()
            .is_none()
    );

    assert_eq!(registry.get("production").unwrap().revision(), 1);
}

#[test]
fn unregisters_collection() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("temporary").unwrap();

    assert!(registry.unregister("temporary").is_some());
    assert!(registry.is_empty());
}

#[test]
fn returns_collection_names_in_sorted_order() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("zeta").unwrap();
    registry.register("alpha").unwrap();
    registry.register("middle").unwrap();

    assert_eq!(
        registry.names(),
        vec![
            "alpha".to_string(),
            "middle".to_string(),
            "zeta".to_string()
        ]
    );
}

#[test]
fn validates_registry_after_insertions_and_removals() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("production").unwrap();

    registry
        .insert("production", "one", create_interchange("archive-11"))
        .unwrap();
    registry
        .insert("production", "two", create_interchange("archive-12"))
        .unwrap();

    assert!(registry.validate().is_ok());

    registry.remove("production", "one").unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn iterates_over_collections() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry::new();

    registry.register("first").unwrap();
    registry.register("second").unwrap();

    assert_eq!(registry.iter().count(), 2);
}
