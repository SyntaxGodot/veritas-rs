use veritas_core::anchor_policy::{
    AnchorPolicyDecision,
    AnchorPolicyRejection,
    AnchorPolicyWarning,
};
use veritas_core::anchor_policy_audit::{
    AnchorPolicyAuditEvent,
    AnchorPolicyAuditLog,
    AnchorPolicyAuditOutcome,
};
use veritas_core::anchor_policy_evaluator::AnchorPolicyEvaluation;

fn accepted_evaluation() -> AnchorPolicyEvaluation {
    AnchorPolicyEvaluation::new(
        "production",
        1,
        AnchorPolicyDecision::Accepted,
    )
}

fn rejected_evaluation() -> AnchorPolicyEvaluation {
    AnchorPolicyEvaluation::new(
        "production",
        2,
        AnchorPolicyDecision::Rejected(
            AnchorPolicyRejection::SignatureNotVerified,
        ),
    )
}

#[test]
fn records_accepted_policy_evaluation() {
    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &accepted_evaluation(),
        1000,
    )
    .unwrap();

    assert_eq!(
        event.outcome(),
        &AnchorPolicyAuditOutcome::Accepted
    );
    assert!(event.validate().is_ok());
}

#[test]
fn records_rejected_policy_evaluation() {
    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &rejected_evaluation(),
        2000,
    )
    .unwrap();

    assert_eq!(
        event.outcome(),
        &AnchorPolicyAuditOutcome::Rejected
    );
    assert!(event.rejection().is_some());
}

#[test]
fn preserves_policy_identity() {
    let evaluation = AnchorPolicyEvaluation::new(
        "scientific-production",
        7,
        AnchorPolicyDecision::Accepted,
    );

    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &evaluation,
        1000,
    )
    .unwrap();

    assert_eq!(
        event.policy_name(),
        "scientific-production"
    );
    assert_eq!(event.policy_revision(), 7);
}

#[test]
fn preserves_event_timestamp() {
    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &accepted_evaluation(),
        123456789,
    )
    .unwrap();

    assert_eq!(
        event.recorded_at_unix_ms(),
        123456789
    );
}

#[test]
fn rejects_zero_sequence_number() {
    let result = AnchorPolicyAuditEvent::from_evaluation(
        0,
        &accepted_evaluation(),
        1000,
    );

    assert!(result.is_err());
}

#[test]
fn rejects_empty_policy_name() {
    let evaluation = AnchorPolicyEvaluation::new(
        " ",
        1,
        AnchorPolicyDecision::Accepted,
    );

    let result = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &evaluation,
        1000,
    );

    assert!(result.is_err());
}

#[test]
fn rejects_zero_policy_revision() {
    let evaluation = AnchorPolicyEvaluation::new(
        "production",
        0,
        AnchorPolicyDecision::Accepted,
    );

    let result = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &evaluation,
        1000,
    );

    assert!(result.is_err());
}

#[test]
fn records_multiple_events_in_sequence() {
    let mut log = AnchorPolicyAuditLog::new();

    log.append(&accepted_evaluation(), 1000).unwrap();
    log.append(&rejected_evaluation(), 2000).unwrap();
    log.append(&accepted_evaluation(), 3000).unwrap();

    assert_eq!(log.len(), 3);
    assert_eq!(log.events()[0].sequence(), 1);
    assert_eq!(log.events()[1].sequence(), 2);
    assert_eq!(log.events()[2].sequence(), 3);
}

#[test]
fn log_validation_accepts_sequential_events() {
    let mut log = AnchorPolicyAuditLog::new();

    log.append(&accepted_evaluation(), 1000).unwrap();
    log.append(&rejected_evaluation(), 2000).unwrap();

    assert!(log.validate().is_ok());
}

#[test]
fn log_default_is_empty() {
    let log = AnchorPolicyAuditLog::default();

    assert!(log.is_empty());
    assert_eq!(log.len(), 0);
    assert!(log.validate().is_ok());
}

#[test]
fn warning_outcome_is_preserved() {
    let evaluation = AnchorPolicyEvaluation::new(
        "research",
        3,
        AnchorPolicyDecision::AcceptedWithWarnings(vec![
            AnchorPolicyWarning::UnknownProvider(
                "custom_archive".to_owned(),
            ),
        ]),
    );

    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &evaluation,
        4000,
    )
    .unwrap();

    assert_eq!(
        event.outcome(),
        &AnchorPolicyAuditOutcome::AcceptedWithWarnings
    );

    assert_eq!(event.warnings().len(), 1);
    assert!(event.validate().is_ok());
}

#[test]
fn rejected_event_contains_reason() {
    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &rejected_evaluation(),
        1000,
    )
    .unwrap();

    assert_eq!(
        event.rejection(),
        Some("checkpoint signature has not been verified")
    );
}

#[test]
fn audit_log_exposes_immutable_event_slice() {
    let mut log = AnchorPolicyAuditLog::new();

    log.append(&accepted_evaluation(), 1000).unwrap();

    let events = log.events();

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].sequence(), 1);
}

#[test]
fn event_version_is_stable() {
    let event = AnchorPolicyAuditEvent::from_evaluation(
        1,
        &accepted_evaluation(),
        1000,
    )
    .unwrap();

    assert_eq!(event.version(), 1);
}
