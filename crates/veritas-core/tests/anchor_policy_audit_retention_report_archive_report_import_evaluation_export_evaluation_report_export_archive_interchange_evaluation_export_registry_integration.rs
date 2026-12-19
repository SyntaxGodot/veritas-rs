#![forbid(unsafe_code)]

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError,
};

use veritas_core::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
};

#[test]
fn registers_empty_store() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    let revision = registry
        .register("primary")
        .expect("registration should succeed");

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(!registry.is_empty());
    assert!(registry.get("primary").is_some());
    assert!(registry.validate().is_ok());
}

#[test]
fn rejects_empty_name() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    let result = registry.register(" ");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::EmptyName)
    ));
}

#[test]
fn rejects_duplicate_registration() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let result = registry.register("primary");

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::AlreadyRegistered(name))
            if name == "primary"
    ));

    assert_eq!(registry.len(), 1);
}

#[test]
fn replaces_store_and_increments_revision() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let replacement =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    let revision = registry
        .replace("primary", replacement)
        .expect("replacement should succeed");

    assert_eq!(revision, 2);
    assert_eq!(registry.get("primary").unwrap().revision(), 2);
    assert!(registry.validate().is_ok());
}

#[test]
fn rejects_replacement_of_unknown_name() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    let replacement =
        InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new();

    let result = registry.replace("missing", replacement);

    assert!(matches!(
        result,
        Err(RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::NotFound(name))
            if name == "missing"
    ));
}

#[test]
fn removes_registered_store() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let removed = registry.remove("primary");

    assert!(removed.is_some());
    assert!(registry.get("primary").is_none());
    assert!(registry.is_empty());
}

#[test]
fn returns_sorted_registry_names() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("zeta").unwrap();
    registry.register("alpha").unwrap();
    registry.register("middle").unwrap();

    assert_eq!(
        registry.names(),
        vec![
            "alpha".to_owned(),
            "middle".to_owned(),
            "zeta".to_owned()
        ]
    );
}

#[test]
fn iterates_over_registered_entries() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("first").unwrap();
    registry.register("second").unwrap();

    let names: Vec<String> = registry
        .entries()
        .map(|(name, entry)| {
            assert_eq!(name, entry.name());
            name.clone()
        })
        .collect();

    assert_eq!(names, vec!["first", "second"]);
}

#[test]
fn exposes_mutable_store_access() {
    let mut registry =
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry::new();

    registry.register("primary").unwrap();

    let entry = registry.get_mut("primary").unwrap();

    assert!(entry.store().is_empty());
    entry.store_mut().clear();

    assert_eq!(entry.revision(), 1);
}
