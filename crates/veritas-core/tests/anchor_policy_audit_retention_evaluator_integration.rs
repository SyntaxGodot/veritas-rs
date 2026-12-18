use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionPolicy,
};
use veritas_core::anchor_policy_audit_retention_evaluator::{
    AnchorPolicyAuditRetentionEvaluator,
    RetentionEvaluatorError,
};
use veritas_core::anchor_policy_audit_retention_registry::{
    AnchorPolicyAuditRetentionRegistry,
};

fn build_registry() -> AnchorPolicyAuditRetentionRegistry {
    let mut registry = AnchorPolicyAuditRetentionRegistry::new();

    let policy = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        Some(5_000),
        true,
    )
    .expect("valid policy");

    registry
        .register("standard", policy)
        .expect("registration succeeds");

    registry
}

fn evaluate(
    registry: &AnchorPolicyAuditRetentionRegistry,
    verified: bool,
) -> Result<
    veritas_core::anchor_policy_audit_retention_evaluator::RetentionEvaluationRecord,
    RetentionEvaluatorError,
> {
    AnchorPolicyAuditRetentionEvaluator::evaluate(
        registry,
        "standard",
        "archive-001",
        10_000,
        10_600,
        verified,
    )
}

#[test]
fn evaluator_records_policy_identity() {
    let registry = build_registry();

    let record = evaluate(&registry, true)
        .expect("evaluation succeeds");

    assert_eq!(record.evaluator_version(), 1);
    assert_eq!(record.policy_name(), "standard");
    assert_eq!(record.policy_revision(), 1);
    assert_eq!(record.archive_id(), "archive-001");
    assert_eq!(record.archive_created_at_unix_ms(), 10_000);
    assert_eq!(record.evaluated_at_unix_ms(), 10_600);
    assert!(record.archive_verified());
    assert!(record.validate().is_ok());
}

#[test]
fn evaluator_produces_archival_decision() {
    let registry = build_registry();

    let record = evaluate(&registry, true)
        .expect("evaluation succeeds");

    assert!(record.decision().eligible_for_archival());
    assert!(!record.decision().eligible_for_expiration());
}

#[test]
fn unverified_archive_is_not_eligible_when_verification_is_required() {
    let registry = build_registry();

    let record = evaluate(&registry, false)
        .expect("evaluation succeeds");

    assert!(!record.decision().eligible_for_archival());
    assert!(!record.archive_verified());
}

#[test]
fn evaluator_preserves_policy_revision_after_replacement() {
    let mut registry = build_registry();

    let replacement = AnchorPolicyAuditRetentionPolicy::new(
        2_000,
        1_000,
        Some(10_000),
        false,
    )
    .expect("valid replacement");

    registry
        .replace("standard", replacement)
        .expect("replacement succeeds");

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-002",
        20_000,
        21_500,
        false,
    )
    .expect("evaluation succeeds");

    assert_eq!(record.policy_revision(), 2);
    assert!(record.decision().eligible_for_archival());
}

#[test]
fn missing_policy_returns_registry_error() {
    let registry = AnchorPolicyAuditRetentionRegistry::new();

    let result = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "missing",
        "archive-001",
        10_000,
        11_000,
        true,
    );

    assert!(matches!(
        result,
        Err(RetentionEvaluatorError::Registry(_))
    ));
}

#[test]
fn empty_policy_name_is_rejected() {
    let registry = build_registry();

    let result = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        " ",
        "archive-001",
        10_000,
        11_000,
        true,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionEvaluatorError::EmptyPolicyName
    );
}

#[test]
fn empty_archive_id_is_rejected() {
    let registry = build_registry();

    let result = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        " ",
        10_000,
        11_000,
        true,
    );

    assert_eq!(
        result.unwrap_err(),
        RetentionEvaluatorError::EmptyArchiveId
    );
}

#[test]
fn invalid_archive_creation_timestamp_is_rejected() {
    let registry = build_registry();

    let result = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-001",
        0,
        11_000,
        true,
    );

    assert!(matches!(
        result,
        Err(RetentionEvaluatorError::Evaluation(_))
    ));
}

#[test]
fn evaluation_before_archive_creation_is_rejected() {
    let registry = build_registry();

    let result = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-001",
        11_000,
        10_000,
        true,
    );

    assert!(matches!(
        result,
        Err(RetentionEvaluatorError::Evaluation(_))
    ));
}

#[test]
fn expiration_is_reported_after_maximum_retention() {
    let registry = build_registry();

    let record = AnchorPolicyAuditRetentionEvaluator::evaluate(
        &registry,
        "standard",
        "archive-expired",
        10_000,
        15_000,
        true,
    )
    .expect("evaluation succeeds");

    assert!(record.decision().eligible_for_archival());
    assert!(record.decision().eligible_for_expiration());
}

#[test]
fn evaluation_record_contains_reasons() {
    let registry = build_registry();

    let record = evaluate(&registry, false)
        .expect("evaluation succeeds");

    assert!(!record.decision().reasons().is_empty());
}
