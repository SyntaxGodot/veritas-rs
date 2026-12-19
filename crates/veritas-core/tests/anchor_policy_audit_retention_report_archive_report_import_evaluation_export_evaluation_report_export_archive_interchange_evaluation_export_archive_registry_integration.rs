#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_registry::{
    EvaluationExportArchiveRegistry,
    EvaluationExportArchiveRegistryError,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_store::InMemoryEvaluationExportArchiveStore;

#[test]
fn creates_empty_registry() {
    let registry = EvaluationExportArchiveRegistry::new();

    assert_eq!(registry.revision(), 0);
    assert_eq!(registry.len(), 0);
    assert!(registry.is_empty());
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_named_store() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    let revision = registry.register("primary").unwrap();

    assert_eq!(revision, 1);
    assert_eq!(registry.revision(), 1);
    assert_eq!(registry.len(), 1);
    assert!(!registry.is_empty());

    let entry = registry.get("primary").unwrap();
    assert_eq!(entry.name(), "primary");
    assert_eq!(entry.revision(), 1);
    assert!(entry.store().is_empty());
}

#[test]
fn rejects_empty_name() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    let result = registry.register(" ");

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryError::EmptyName)
    ));
}

#[test]
fn rejects_duplicate_name() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("primary").unwrap();

    let result = registry.register("primary");

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryError::DuplicateName(name))
            if name == "primary"
    ));

    assert_eq!(registry.len(), 1);
    assert_eq!(registry.revision(), 1);
}

#[test]
fn registers_entries_in_deterministic_order() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("store-c").unwrap();
    registry.register("store-a").unwrap();
    registry.register("store-b").unwrap();

    let names: Vec<&str> = registry.entries().map(|entry| entry.name()).collect();

    assert_eq!(names, vec!["store-a", "store-b", "store-c"]);
}

#[test]
fn replaces_existing_store_and_increments_revision() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("primary").unwrap();

    let replacement = InMemoryEvaluationExportArchiveStore::new();
    let revision = registry.replace("primary", replacement).unwrap();

    assert_eq!(revision, 2);
    assert_eq!(registry.revision(), 2);
    assert_eq!(registry.get("primary").unwrap().revision(), 2);
    assert!(registry.get("primary").unwrap().store().is_empty());
}

#[test]
fn rejects_replacement_of_unknown_name() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    let result = registry.replace(
        "missing",
        InMemoryEvaluationExportArchiveStore::new(),
    );

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryError::UnknownName(name))
            if name == "missing"
    ));

    assert_eq!(registry.revision(), 0);
}

#[test]
fn unregisters_existing_store() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("primary").unwrap();

    let removed = registry.unregister("primary").unwrap();

    assert!(removed.is_empty());
    assert!(registry.get("primary").is_none());
    assert!(registry.is_empty());
    assert_eq!(registry.revision(), 2);
    assert!(registry.validate().is_ok());
}

#[test]
fn rejects_unregister_of_unknown_name() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    let result = registry.unregister("missing");

    assert!(matches!(
        result,
        Err(EvaluationExportArchiveRegistryError::UnknownName(name))
            if name == "missing"
    ));

    assert_eq!(registry.revision(), 0);
}

#[test]
fn validates_registered_entries() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("primary").unwrap();
    registry.register("secondary").unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn mutable_entry_access_preserves_entry_identity() {
    let mut registry = EvaluationExportArchiveRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get_mut("primary").unwrap();

    assert_eq!(entry.name(), "primary");
    assert_eq!(entry.revision(), 1);
    assert!(entry.validate().is_ok());
}
