use veritas_core::anchor_policy::AnchorPolicy;
use veritas_core::anchor_policy_registry::{
    AnchorPolicyRegistry,
    AnchorPolicyRegistryError,
};

#[test]
fn registry_supports_multiple_named_policies() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Production security policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry
        .register(
            "research",
            "Research experimentation policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert_eq!(registry.len(), 2);
    assert!(registry.contains("production"));
    assert!(registry.contains("research"));
}

#[test]
fn duplicate_names_are_rejected() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Initial policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    let result = registry.register(
        "production",
        "Second policy",
        AnchorPolicy::permissive(),
    );

    assert!(matches!(
        result,
        Err(AnchorPolicyRegistryError::AlreadyExists(_))
    ));
}

#[test]
fn policy_replacement_increments_revision() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Initial policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    let revision = registry
        .replace(
            "production",
            "Updated policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert_eq!(revision, 2);
}

#[test]
fn replacement_preserves_policy_name() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Initial policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry
        .replace(
            "production",
            "Updated policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert_eq!(
        registry.get("production").unwrap().name(),
        "production"
    );
}

#[test]
fn replacement_updates_description() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Initial description",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry
        .replace(
            "production",
            "Updated description",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert_eq!(
        registry.get("production").unwrap().description(),
        "Updated description"
    );
}

#[test]
fn unknown_policy_cannot_be_replaced() {
    let mut registry = AnchorPolicyRegistry::new();

    let result = registry.replace(
        "missing",
        "Updated policy",
        AnchorPolicy::strict(),
    );

    assert!(matches!(
        result,
        Err(AnchorPolicyRegistryError::NotFound(_))
    ));
}

#[test]
fn unknown_policy_cannot_be_removed() {
    let mut registry = AnchorPolicyRegistry::new();

    let result = registry.remove("missing");

    assert!(matches!(
        result,
        Err(AnchorPolicyRegistryError::NotFound(_))
    ));
}

#[test]
fn removing_policy_reduces_registry_size() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "temporary",
            "Temporary policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry.remove("temporary").unwrap();

    assert!(registry.is_empty());
}

#[test]
fn names_are_returned_deterministically() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register("gamma", "Gamma policy", AnchorPolicy::strict())
        .unwrap();

    registry
        .register("alpha", "Alpha policy", AnchorPolicy::strict())
        .unwrap();

    registry
        .register("beta", "Beta policy", AnchorPolicy::strict())
        .unwrap();

    let names: Vec<&str> = registry.names().collect();

    assert_eq!(names, vec!["alpha", "beta", "gamma"]);
}

#[test]
fn retrieves_policy_without_exposing_mutability() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Production policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    let policy = registry.get_policy("production").unwrap();

    assert_eq!(policy.version(), 1);
}

#[test]
fn validates_complete_registry() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Production policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry
        .register(
            "research",
            "Research policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert!(registry.validate().is_ok());
}

#[test]
fn registry_default_is_empty() {
    let registry = AnchorPolicyRegistry::default();

    assert!(registry.is_empty());
    assert_eq!(registry.version(), 1);
}

#[test]
fn registered_policy_starts_at_revision_one() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Production policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    assert_eq!(
        registry.get("production").unwrap().revision(),
        1
    );
}
