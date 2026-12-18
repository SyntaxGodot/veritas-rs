use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_registry::{
    RetentionArchiveExportEvaluationReportExportArchiveRegistry,
    RetentionArchiveExportEvaluationReportExportArchiveRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
};

#[test]
fn creates_empty_registry() {
    let registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    assert!(registry.is_empty());
    assert_eq!(registry.len(), 0);
    assert!(registry.validate().is_ok());
}

#[test]
fn registers_archive_store() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let revision = registry.register("production").unwrap();

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("production").is_some());
}

#[test]
fn rejects_empty_registry_name() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let result = registry.register(" ");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveRegistryError::EmptyName)
    ));
    assert!(registry.is_empty());
}

#[test]
fn rejects_duplicate_registration() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();

    let result = registry.register("production");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveRegistryError::AlreadyRegistered(_))
    ));
    assert_eq!(registry.len(), 1);
}

#[test]
fn retrieves_registered_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("research").unwrap();

    let entry = registry.get("research").unwrap();

    assert_eq!(entry.name(), "research");
    assert_eq!(entry.revision(), 1);
    assert!(entry.store().is_empty());
}

#[test]
fn returns_none_for_unknown_name() {
    let registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    assert!(registry.get("unknown").is_none());
}

#[test]
fn replaces_store_and_increments_revision() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();

    let replacement =
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new();

    let revision = registry
        .replace("production", replacement)
        .unwrap();

    assert_eq!(revision, 2);
    assert_eq!(
        registry.get("production").unwrap().revision(),
        2
    );
}

#[test]
fn rejects_replacement_of_unknown_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    let result = registry.replace(
        "missing",
        InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new(),
    );

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportExportArchiveRegistryError::NotFound(_))
    ));
}

#[test]
fn removes_registered_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("temporary").unwrap();

    let removed = registry.remove("temporary");

    assert!(removed.is_some());
    assert!(registry.is_empty());
}

#[test]
fn returns_none_when_removing_unknown_entry() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    assert!(registry.remove("missing").is_none());
}

#[test]
fn returns_names_in_sorted_order() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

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
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("first").unwrap();
    registry.register("second").unwrap();

    assert_eq!(registry.entries().count(), 2);
}

#[test]
fn validates_registry_after_replacement() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("production").unwrap();

    registry
        .replace(
            "production",
            InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new(),
        )
        .unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn mutable_entry_access_preserves_registry_metadata() {
    let mut registry =
        RetentionArchiveExportEvaluationReportExportArchiveRegistry::new();

    registry.register("research").unwrap();

    let entry = registry.get_mut("research").unwrap();

    assert_eq!(entry.name(), "research");
    assert_eq!(entry.revision(), 1);

    assert!(registry.validate().is_ok());
}
