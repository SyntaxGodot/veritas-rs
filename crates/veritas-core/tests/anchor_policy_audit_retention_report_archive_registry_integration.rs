use veritas_core::anchor_policy_audit_retention_report_archive_registry::{
    AnchorPolicyAuditRetentionReportArchiveRegistry,
    RetentionArchiveRegistryError,
};
use veritas_core::anchor_policy_audit_retention_report_archive_store::{
    InMemoryRetentionReportArchiveStore,
};

#[test]
fn registers_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    let revision = registry
        .register("production")
        .expect("registration succeeds");

    assert_eq!(revision, 1);
    assert_eq!(registry.len(), 1);
    assert!(registry.get("production").is_some());
}

#[test]
fn rejects_empty_collection_name() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    assert_eq!(
        registry.register(" "),
        Err(RetentionArchiveRegistryError::InvalidName)
    );
}

#[test]
fn rejects_duplicate_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry
        .register("production")
        .expect("first registration succeeds");

    assert_eq!(
        registry.register("production"),
        Err(RetentionArchiveRegistryError::AlreadyRegistered(
            "production".to_owned()
        ))
    );
}

#[test]
fn retrieves_registered_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry
        .register("research")
        .expect("registration succeeds");

    let collection = registry
        .get("research")
        .expect("collection exists");

    assert_eq!(collection.name(), "research");
    assert_eq!(collection.revision(), 1);
    assert!(collection.store().is_empty());
}

#[test]
fn returns_none_for_unknown_collection() {
    let registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    assert!(registry.get("unknown").is_none());
}

#[test]
fn replaces_collection_and_increments_revision() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry
        .register("production")
        .expect("registration succeeds");

    let revision = registry
        .replace(
            "production",
            InMemoryRetentionReportArchiveStore::new(),
        )
        .expect("replacement succeeds");

    assert_eq!(revision, 2);
    assert_eq!(
        registry.get("production").unwrap().revision(),
        2
    );
}

#[test]
fn rejects_replacement_of_unknown_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    assert_eq!(
        registry.replace(
            "missing",
            InMemoryRetentionReportArchiveStore::new()
        ),
        Err(RetentionArchiveRegistryError::NotFound(
            "missing".to_owned()
        ))
    );
}

#[test]
fn removes_collection() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry
        .register("temporary")
        .expect("registration succeeds");

    let removed = registry.remove("temporary");

    assert!(removed.is_some());
    assert!(registry.is_empty());
}

#[test]
fn lists_names_in_sorted_order() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("gamma").unwrap();
    registry.register("alpha").unwrap();
    registry.register("beta").unwrap();

    assert_eq!(
        registry.names(),
        vec![
            "alpha".to_owned(),
            "beta".to_owned(),
            "gamma".to_owned()
        ]
    );
}

#[test]
fn validates_empty_registry() {
    let registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    assert!(registry.validate().is_ok());
}

#[test]
fn validates_registered_collections() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();
    registry.register("research").unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn exposes_registered_entries() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();
    registry.register("research").unwrap();

    let entries = registry.entries();

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name(), "production");
    assert_eq!(entries[1].name(), "research");
}

#[test]
fn mutable_access_preserves_registry_consistency() {
    let mut registry =
        AnchorPolicyAuditRetentionReportArchiveRegistry::new();

    registry.register("production").unwrap();

    let collection = registry
        .get_mut("production")
        .expect("collection exists");

    assert_eq!(collection.revision(), 1);

    assert!(registry.validate().is_ok());
}
