use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionPolicy,
};
use veritas_core::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
    RetentionRegistryError,
};

fn policy(
    minimum: u64,
    archival: u64,
    maximum: Option<u64>,
) -> AnchorPolicyAuditRetentionPolicy {
    AnchorPolicyAuditRetentionPolicy::new(
        minimum,
        archival,
        maximum,
        true,
    )
    .expect("valid retention policy")
}

#[test]
fn new_registry_is_empty() {
    let registry = AnchorPolicyAuditRetentionRegistry::new();

    assert_eq!(registry.version(), 1);
    assert_eq!(registry.len(), 0);
    assert!(registry.is_empty());
    assert!(registry.validate().is_ok());
}

#[test]
fn register_policy_creates_revision_one() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let entry = registry
        .register("scientific-audit", policy(1_000, 500, Some(5_000)))
        .expect("registration succeeds");

    assert_eq!(entry.name(), "scientific-audit");
    assert_eq!(entry.revision(), 1);
    assert_eq!(registry.len(), 1);
}

#[test]
fn duplicate_registration_is_rejected() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("standard", policy(1_000, 500, None))
        .expect("first registration succeeds");

    let result = registry.register(
        "standard",
        policy(2_000, 1_000, None),
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionRegistryError::DuplicatePolicy("standard".to_owned())
    );
}

#[test]
fn empty_policy_name_is_rejected() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let result = registry.register(
        "   ",
        policy(1_000, 500, None),
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionRegistryError::EmptyName
    );
}

#[test]
fn lookup_returns_registered_policy() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("long-term", policy(10_000, 5_000, Some(50_000)))
        .expect("registration succeeds");

    let entry = registry.get("long-term").expect("entry exists");

    assert_eq!(entry.policy().minimum_retention_ms(), 10_000);
    assert_eq!(entry.policy().archival_delay_ms(), 5_000);
    assert_eq!(entry.policy().maximum_retention_ms(), Some(50_000));
}

#[test]
fn missing_policy_returns_not_found() {
    let registry = AnchorPolicyAuditRetentionRegistry::new();

    let result = registry.get("missing");

    assert_eq!(
        result.unwrap_err(),
        RetentionRegistryError::PolicyNotFound("missing".to_owned())
    );
}

#[test]
fn replacement_increments_revision() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("standard", policy(1_000, 500, None))
        .expect("registration succeeds");

    let updated = registry
        .replace("standard", policy(2_000, 1_000, Some(10_000)))
        .expect("replacement succeeds");

    assert_eq!(updated.revision(), 2);
    assert_eq!(updated.policy().minimum_retention_ms(), 2_000);
    assert_eq!(updated.policy().maximum_retention_ms(), Some(10_000));
}

#[test]
fn replacing_missing_policy_is_rejected() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let result = registry.replace(
        "missing",
        policy(1_000, 500, None),
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionRegistryError::PolicyNotFound("missing".to_owned())
    );
}

#[test]
fn remove_policy_updates_registry_size() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("temporary", policy(1_000, 500, None))
        .expect("registration succeeds");

    let removed = registry
        .remove("temporary")
        .expect("removal succeeds");

    assert_eq!(removed.name(), "temporary");
    assert!(registry.is_empty());
}

#[test]
fn names_are_returned_in_sorted_order() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("zeta", policy(1_000, 500, None))
        .expect("registration succeeds");

    registry
        .register("alpha", policy(1_000, 500, None))
        .expect("registration succeeds");

    let names: Vec<&str> = registry.names().collect();

    assert_eq!(names, vec!["alpha", "zeta"]);
}

#[test]
fn registry_exposes_entries() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("first", policy(1_000, 500, None))
        .expect("registration succeeds");

    registry
        .register("second", policy(2_000, 1_000, None))
        .expect("registration succeeds");

    assert_eq!(registry.entries().count(), 2);
    assert!(registry.validate().is_ok());
}

#[test]
fn get_policy_returns_policy_configuration() {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    registry
        .register("standard", policy(3_000, 1_000, Some(20_000)))
        .expect("registration succeeds");

    let retrieved = registry
        .get_policy("standard")
        .expect("policy exists");

    assert_eq!(retrieved.minimum_retention_ms(), 3_000);
    assert_eq!(retrieved.archival_delay_ms(), 1_000);
}
