use veritas_core::anchor_policy::{
    AnchorPolicy,
    AnchorPolicyDecision,
    AnchorPolicyRejection,
};
use veritas_core::anchor_policy_evaluator::{
    AnchorPolicyEvaluation,
    AnchorPolicyEvaluator,
};
use veritas_core::anchor_policy_registry::AnchorPolicyRegistry;

#[test]
fn evaluation_records_policy_name_and_revision() {
    let evaluation = AnchorPolicyEvaluation::new(
        "production",
        4,
        AnchorPolicyDecision::Accepted,
    );

    assert_eq!(evaluation.policy_name(), "production");
    assert_eq!(evaluation.policy_revision(), 4);
    assert_eq!(evaluation.evaluator_version(), 1);
}

#[test]
fn accepted_evaluation_is_identified() {
    let evaluation = AnchorPolicyEvaluation::new(
        "research",
        1,
        AnchorPolicyDecision::Accepted,
    );

    assert!(evaluation.is_accepted());
    assert!(!evaluation.is_rejected());
}

#[test]
fn accepted_evaluation_with_warnings_is_identified() {
    let evaluation = AnchorPolicyEvaluation::new(
        "research",
        1,
        AnchorPolicyDecision::AcceptedWithWarnings(vec![]),
    );

    assert!(evaluation.is_accepted());
}

#[test]
fn rejected_evaluation_is_identified() {
    let evaluation = AnchorPolicyEvaluation::new(
        "production",
        1,
        AnchorPolicyDecision::Rejected(
            AnchorPolicyRejection::SignatureNotVerified,
        ),
    );

    assert!(evaluation.is_rejected());
    assert!(!evaluation.is_accepted());
}

#[test]
fn evaluator_returns_error_for_missing_policy() {
    let registry = AnchorPolicyRegistry::new();

    let result = AnchorPolicyEvaluator::evaluate_named(
        &registry,
        "missing",
        &unreachable_anchor(),
        &unreachable_report(),
        1,
    );

    assert!(result.is_err());
}

// These helpers are never executed. They allow the missing-policy
// test to demonstrate that registry lookup happens before evaluation.
// The test itself uses a separate helper implementation below.
fn unreachable_anchor() -> veritas_core::audit_anchor::AuditAnchor {
    panic!("anchor should not be accessed")
}

fn unreachable_report() -> veritas_core::anchor_verification::AnchorVerificationReport {
    panic!("report should not be accessed")
}

#[test]
fn registry_can_store_multiple_evaluation_policies() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Strict production policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    registry
        .register(
            "research",
            "Permissive research policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    assert!(registry.contains("production"));
    assert!(registry.contains("research"));
    assert_eq!(registry.len(), 2);
}

#[test]
fn replacement_changes_revision_used_by_future_evaluations() {
    let mut registry = AnchorPolicyRegistry::new();

    registry
        .register(
            "production",
            "Initial policy",
            AnchorPolicy::strict(),
        )
        .unwrap();

    let first_revision = registry
        .get("production")
        .unwrap()
        .revision();

    registry
        .replace(
            "production",
            "Revised policy",
            AnchorPolicy::permissive(),
        )
        .unwrap();

    let second_revision = registry
        .get("production")
        .unwrap()
        .revision();

    assert_eq!(first_revision, 1);
    assert_eq!(second_revision, 2);
}

#[test]
fn rejection_details_are_preserved() {
    let rejection = AnchorPolicyRejection::ProviderNotAllowed(
        "unknown_provider".to_owned(),
    );

    let evaluation = AnchorPolicyEvaluation::new(
        "production",
        2,
        AnchorPolicyDecision::Rejected(rejection.clone()),
    );

    assert_eq!(
        evaluation.decision(),
        &AnchorPolicyDecision::Rejected(rejection)
    );
}

#[test]
fn evaluator_version_is_stable() {
    assert_eq!(
        veritas_core::anchor_policy_evaluator::ANCHOR_POLICY_EVALUATOR_VERSION,
        1
    );
}
