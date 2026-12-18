use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
    RetentionArchiveExportEvaluationReportExportRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportStore,
};

#[test]
fn creates_empty_registry() {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_store_with_initial_revision() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let revision = registry.register("primary").unwrap();

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("primary").is_some());
}

#[test]
fn rejects_empty_registry_name() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let result = registry.register("  ");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportRegistryError::EmptyName)
    ));
    assert!(registry.is_empty());
}

#[test]
fn rejects_duplicate_registration() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("primary").unwrap();

    let result = registry.register("primary");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportRegistryError::AlreadyRegistered(_))
    ));
    assert_eq!(registry.len(), 1);
}

#[test]
fn retrieves_registered_store() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("archive").unwrap();

    let entry = registry.get("archive").unwrap();

    assert_eq!(entry.name(), "archive");
    assert_eq!(entry.revision(), 1);
    assert!(entry.store().is_empty());
}

#[test]
fn returns_none_for_missing_store() {
    let registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    assert!(registry.get("missing").is_none());
}

#[test]
fn replaces_store_and_increments_revision() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("primary").unwrap();

    let replacement = InMemoryRetentionArchiveExportEvaluationReportExportStore::new();

    let revision = registry.replace("primary", replacement).unwrap();

    assert_eq!(revision, 2);
    assert_eq!(registry.get("primary").unwrap().revision(), 2);
}

#[test]
fn rejects_replacement_of_missing_store() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    let result = registry.replace(
        "missing",
        InMemoryRetentionArchiveExportEvaluationReportExportStore::new(),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportRegistryError::NotFound(_))
    ));
}

#[test]
fn removes_registered_store() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("temporary").unwrap();

    let removed = registry.remove("temporary");

    assert!(removed.is_some());
    assert!(registry.is_empty());
}

#[test]
fn removing_missing_store_returns_none() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    assert!(registry.remove("missing").is_none());
}

#[test]
fn returns_names_in_sorted_order() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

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
fn iterates_over_registered_entries() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("one").unwrap();
    registry.register("two").unwrap();

    assert_eq!(registry.entries().count(), 2);
}

#[test]
fn exposes_mutable_store_access() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("mutable").unwrap();

    let entry = registry.get_mut("mutable").unwrap();

    assert_eq!(entry.name(), "mutable");
    assert_eq!(entry.revision(), 1);
}

#[test]
fn validates_registry_after_operations() {
    let mut registry = RetentionArchiveExportEvaluationReportExportRegistry::new();

    registry.register("first").unwrap();
    registry.register("second").unwrap();

    assert!(registry.validate().is_ok());

    registry.remove("first");

    assert!(registry.validate().is_ok());
}
