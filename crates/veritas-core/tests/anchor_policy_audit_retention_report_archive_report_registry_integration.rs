use veritas_core::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
    RetentionArchiveEvaluationReportRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_report_store::{
    InMemoryRetentionArchiveEvaluationReportStore,
};

#[test]
fn registers_named_report_store() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    let revision = registry
        .register("primary")
        .expect("registration should succeed");

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(!registry.is_empty());
    assert!(registry.validate().is_ok());
}

#[test]
fn rejects_empty_names() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    let result = registry.register("  ");

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportRegistryError::EmptyName)
    );
}

#[test]
fn rejects_duplicate_names() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("primary").unwrap();

    let result = registry.register("primary");

    assert_eq!(
        result,
        Err(
            RetentionArchiveEvaluationReportRegistryError::AlreadyRegistered(
                "primary".to_owned()
            )
        )
    );
}

#[test]
fn retrieves_registered_store() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry
        .get("primary")
        .expect("registered entry should exist");

    assert_eq!(entry.name(), "primary");
    assert_eq!(entry.revision(), 1);
    assert!(entry.store().is_empty());
}

#[test]
fn replaces_store_and_increments_revision() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("primary").unwrap();

    let replacement = InMemoryRetentionArchiveEvaluationReportStore::new();

    let revision = registry
        .replace("primary", replacement)
        .expect("replacement should succeed");

    assert_eq!(revision, 2);

    let entry = registry.get("primary").unwrap();
    assert_eq!(entry.revision(), 2);
}

#[test]
fn rejects_replacement_for_unknown_name() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    let result = registry.replace(
        "missing",
        InMemoryRetentionArchiveEvaluationReportStore::new(),
    );

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportRegistryError::NotFound(
            "missing".to_owned()
        ))
    );
}

#[test]
fn removes_registered_store() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("primary").unwrap();

    let removed = registry
        .remove("primary")
        .expect("removal should succeed");

    assert_eq!(removed.name(), "primary");
    assert_eq!(removed.revision(), 1);
    assert!(registry.is_empty());
}

#[test]
fn rejects_removal_of_unknown_name() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    let result = registry.remove("missing");

    assert_eq!(
        result,
        Err(RetentionArchiveEvaluationReportRegistryError::NotFound(
            "missing".to_owned()
        ))
    );
}

#[test]
fn lists_names_in_sorted_order() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("gamma").unwrap();
    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    assert_eq!(
        registry.names(),
        vec!["alpha", "beta", "gamma"]
    );
}

#[test]
fn exposes_entries_for_read_only_iteration() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    let names: Vec<&str> = registry
        .entries()
        .map(|(name, entry)| {
            assert_eq!(name, entry.name());
            name
        })
        .collect();

    assert_eq!(names, vec!["alpha", "beta"]);
}

#[test]
fn supports_mutating_registered_store() {
    let mut registry = RetentionArchiveEvaluationReportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get_mut("primary").unwrap();

    assert!(entry.store_mut().is_empty());
    assert!(registry.validate().is_ok());
}

#[test]
fn validates_empty_registry() {
    let registry = RetentionArchiveEvaluationReportRegistry::new();

    assert!(registry.is_empty());
    assert!(registry.validate().is_ok());
}
