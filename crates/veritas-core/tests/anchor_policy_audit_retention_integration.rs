use veritas_core::anchor_policy_audit_retention::{
    AnchorPolicyAuditRetentionError,
    AnchorPolicyAuditRetentionPolicy,
};

fn policy() -> AnchorPolicyAuditRetentionPolicy {
    AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        Some(5_000),
        true,
    )
    .expect("valid retention policy")
}

#[test]
fn policy_exposes_configuration() {
    let policy = policy();

    assert_eq!(policy.version(), 1);
    assert_eq!(policy.minimum_retention_ms(), 1_000);
    assert_eq!(policy.archival_delay_ms(), 500);
    assert_eq!(policy.maximum_retention_ms(), Some(5_000));
    assert!(policy.requires_verified_archive());
    assert!(policy.validate().is_ok());
}

#[test]
fn zero_minimum_retention_is_rejected() {
    let result = AnchorPolicyAuditRetentionPolicy::new(
        0,
        500,
        Some(5_000),
        false,
    );

    assert_eq!(
        result.unwrap_err(),
        AnchorPolicyAuditRetentionError::InvalidMinimumRetention
    );
}

#[test]
fn zero_archival_delay_is_rejected() {
    let result = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        0,
        Some(5_000),
        false,
    );

    assert_eq!(
        result.unwrap_err(),
        AnchorPolicyAuditRetentionError::InvalidArchivalDelay
    );
}

#[test]
fn maximum_retention_cannot_be_shorter_than_minimum() {
    let result = AnchorPolicyAuditRetentionPolicy::new(
        2_000,
        500,
        Some(1_000),
        false,
    );

    assert_eq!(
        result.unwrap_err(),
        AnchorPolicyAuditRetentionError::InvalidMaximumRetention
    );
}

#[test]
fn archival_requires_verification_when_configured() {
    let decision = policy()
        .evaluate(10_000, 10_600, false)
        .expect("evaluation succeeds");

    assert!(!decision.eligible_for_archival());
    assert!(!decision.eligible_for_expiration());
    assert!(decision.reasons().iter().any(|reason| {
        reason.contains("verification")
    }));
}

#[test]
fn verified_archive_becomes_eligible_for_archival() {
    let decision = policy()
        .evaluate(10_000, 10_600, true)
        .expect("evaluation succeeds");

    assert!(decision.eligible_for_archival());
    assert!(!decision.eligible_for_expiration());
}

#[test]
fn minimum_retention_is_enforced() {
    let decision = policy()
        .evaluate(10_000, 10_500, true)
        .expect("evaluation succeeds");

    assert_eq!(decision.retention_remaining_ms(), 500);
    assert!(decision.reasons().iter().any(|reason| {
        reason.contains("minimum retention")
    }));
}

#[test]
fn expiration_becomes_eligible_after_maximum_retention() {
    let decision = policy()
        .evaluate(10_000, 15_000, true)
        .expect("evaluation succeeds");

    assert!(decision.eligible_for_archival());
    assert!(decision.eligible_for_expiration());
    assert_eq!(decision.retention_remaining_ms(), 0);
}

#[test]
fn archive_created_at_zero_is_rejected() {
    let result = policy().evaluate(0, 10_000, true);

    assert_eq!(
        result.unwrap_err(),
        AnchorPolicyAuditRetentionError::InvalidCreationTimestamp
    );
}

#[test]
fn evaluation_before_creation_is_rejected() {
    let result = policy().evaluate(10_000, 9_999, true);

    assert_eq!(
        result.unwrap_err(),
        AnchorPolicyAuditRetentionError::InvalidEvaluationTimestamp
    );
}

#[test]
fn policy_without_maximum_retention_never_expires() {
    let policy = AnchorPolicyAuditRetentionPolicy::new(
        1_000,
        500,
        None,
        false,
    )
    .expect("valid policy");

    let decision = policy
        .evaluate(10_000, 1_000_000, true)
        .expect("evaluation succeeds");

    assert!(decision.eligible_for_archival());
    assert!(!decision.eligible_for_expiration());
}

#[test]
fn minimum_retention_remaining_saturates_at_zero() {
    let decision = policy()
        .evaluate(10_000, 20_000, true)
        .expect("evaluation succeeds");

    assert_eq!(decision.retention_remaining_ms(), 0);
}

#[test]
fn decision_preserves_evaluation_timestamps() {
    let decision = policy()
        .evaluate(12_000, 12_600, true)
        .expect("evaluation succeeds");

    assert_eq!(decision.archive_created_at_unix_ms(), 12_000);
    assert_eq!(decision.evaluated_at_unix_ms(), 12_600);
}
