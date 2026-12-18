use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_registry::{
    RetentionArchiveReportImportEvaluationExportRegistry,
    RetentionArchiveReportImportEvaluationExportRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_store::{
    InMemoryRetentionArchiveReportImportEvaluationExportStore,
};

#[test]
fn creates_empty_registry() {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_new_store() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let revision = registry.register("primary").unwrap();

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("primary").is_some());
}

#[test]
fn rejects_empty_name() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let result = registry.register(" ");

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportRegistryError::EmptyName)
    ));
}

#[test]
fn rejects_duplicate_registration() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let result = registry.register("primary");

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportRegistryError::AlreadyRegistered(name))
            if name == "primary"
    ));
}

#[test]
fn retrieves_registered_store() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get("primary").unwrap();

    assert_eq!(entry.name(), "primary");
    assert_eq!(entry.revision(), 1);
    assert!(entry.store().is_empty());
}

#[test]
fn returns_none_for_unknown_store() {
    let registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    assert!(registry.get("missing").is_none());
}

#[test]
fn returns_registered_names_in_sorted_order() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("gamma").unwrap();
    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    assert_eq!(
        registry.names(),
        vec!["alpha", "beta", "gamma"]
    );
}

#[test]
fn replaces_store_and_increments_revision() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let replacement =
        InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    let revision = registry.replace("primary", replacement).unwrap();

    assert_eq!(revision, 2);
    assert_eq!(
        registry.get("primary").unwrap().revision(),
        2
    );
}

#[test]
fn replacement_of_unknown_store_fails() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    let replacement =
        InMemoryRetentionArchiveReportImportEvaluationExportStore::new();

    let result = registry.replace("missing", replacement);

    assert!(matches!(
        result,
        Err(RetentionArchiveReportImportEvaluationExportRegistryError::NotFound(name))
            if name == "missing"
    ));
}

#[test]
fn removes_registered_store() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let removed = registry.remove("primary");

    assert!(removed.is_some());
    assert!(registry.is_empty());
}

#[test]
fn removing_unknown_store_returns_none() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    assert!(registry.remove("missing").is_none());
}

#[test]
fn mutable_lookup_provides_store_access() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get_mut("primary").unwrap();

    assert_eq!(entry.name(), "primary");
    assert!(entry.store_mut().is_empty());
}

#[test]
fn iterates_over_registered_entries() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    assert_eq!(registry.entries().count(), 2);
}

#[test]
fn validates_registry() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn validates_after_replacement() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    registry
        .replace(
            "primary",
            InMemoryRetentionArchiveReportImportEvaluationExportStore::new(),
        )
        .unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn replacement_increments_revision_multiple_times() {
    let mut registry = RetentionArchiveReportImportEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let first = registry
        .replace(
            "primary",
            InMemoryRetentionArchiveReportImportEvaluationExportStore::new(),
        )
        .unwrap();

    let second = registry
        .replace(
            "primary",
            InMemoryRetentionArchiveReportImportEvaluationExportStore::new(),
        )
        .unwrap();

    assert_eq!(first, 2);
    assert_eq!(second, 3);
    assert_eq!(registry.get("primary").unwrap().revision(), 3);
}
