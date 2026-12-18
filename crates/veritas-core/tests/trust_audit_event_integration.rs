use serde_json::Value;
use veritas_core::key_fingerprint::{
    fingerprint_public_key,
    KeyAlgorithm,
};
use veritas_core::trust_audit_event::{
    TrustAuditAction,
    TrustAuditDetail,
    TrustAuditError,
    TrustAuditEvent,
    TrustAuditOutcome,
    TRUST_AUDIT_EVENT_VERSION,
};
use veritas_core::trust_decision::OverallDecision;
use veritas_core::trust_policy::TrustRejectionReason;
use veritas_core::trusted_signer_registry::TrustLevel;

fn fingerprint(seed: u8) -> veritas_core::key_fingerprint::KeyFingerprint {
    fingerprint_public_key(KeyAlgorithm::Ed25519, &[seed; 32])
        .expect("fingerprint creation should succeed")
}

fn registration_event() -> TrustAuditEvent {
    TrustAuditEvent::new(
        "integration-event-001",
        1_800_000_000_000,
        TrustAuditAction::SignerRegistered,
        TrustAuditOutcome::Success,
        fingerprint(71),
        TrustAuditDetail::registry_change(
            None,
            Some(TrustLevel::Trusted),
        ),
    )
    .expect("registration event should be valid")
}

#[test]
fn event_contains_expected_version_and_identity() {
    let event = registration_event();

    assert_eq!(event.version(), TRUST_AUDIT_EVENT_VERSION);
    assert_eq!(event.event_id(), "integration-event-001");
    assert_eq!(
        event.action(),
        &TrustAuditAction::SignerRegistered
    );
    assert_eq!(event.outcome(), &TrustAuditOutcome::Success);
}

#[test]
fn event_preserves_timestamp_and_fingerprint() {
    let event = registration_event();

    assert_eq!(event.timestamp_unix_ms(), 1_800_000_000_000);
    assert_eq!(event.fingerprint(), &fingerprint(71));
}

#[test]
fn registration_event_records_registry_transition() {
    let event = registration_event();

    assert_eq!(
        event.detail(),
        &TrustAuditDetail::RegistryChanged {
            previous_level: None,
            resulting_level: Some(TrustLevel::Trusted),
        }
    );
}

#[test]
fn revocation_event_records_trust_transition() {
    let event = TrustAuditEvent::new(
        "integration-event-002",
        1_800_000_000_100,
        TrustAuditAction::SignerRevoked,
        TrustAuditOutcome::Success,
        fingerprint(72),
        TrustAuditDetail::registry_change(
            Some(TrustLevel::Trusted),
            Some(TrustLevel::Revoked),
        ),
    )
    .unwrap();

    assert_eq!(
        event.detail(),
        &TrustAuditDetail::RegistryChanged {
            previous_level: Some(TrustLevel::Trusted),
            resulting_level: Some(TrustLevel::Revoked),
        }
    );
}

#[test]
fn rejected_evaluation_records_reason() {
    let event = TrustAuditEvent::new(
        "integration-event-003",
        1_800_000_000_200,
        TrustAuditAction::TrustEvaluated,
        TrustAuditOutcome::Rejected,
        fingerprint(73),
        TrustAuditDetail::evaluation(
            OverallDecision::Rejected,
            Some(TrustRejectionReason::RevokedSigner),
        ),
    )
    .unwrap();

    assert_eq!(
        event.detail(),
        &TrustAuditDetail::Evaluation {
            decision: OverallDecision::Rejected,
            rejection_reason: Some(
                TrustRejectionReason::RevokedSigner
            ),
        }
    );
}

#[test]
fn event_round_trip_preserves_all_fields() {
    let event = registration_event();

    let bytes = serde_json::to_vec(&event)
        .expect("event serialization should succeed");

    let restored: TrustAuditEvent = serde_json::from_slice(&bytes)
        .expect("event deserialization should succeed");

    assert_eq!(restored, event);
    assert!(restored.validate().is_ok());
}

#[test]
fn event_can_be_inspected_as_json() {
    let event = registration_event();

    let value: Value =
        serde_json::to_value(&event).expect("JSON conversion should succeed");

    assert_eq!(value["version"], TRUST_AUDIT_EVENT_VERSION);
    assert_eq!(value["event_id"], "integration-event-001");
    assert_eq!(value["timestamp_unix_ms"], 1_800_000_000_000_u64);
    assert_eq!(value["action"], "SignerRegistered");
}

#[test]
fn empty_event_identifier_is_rejected() {
    let result = TrustAuditEvent::new(
        "",
        1,
        TrustAuditAction::SignerRegistered,
        TrustAuditOutcome::Success,
        fingerprint(74),
        TrustAuditDetail::registry_change(
            None,
            Some(TrustLevel::Trusted),
        ),
    );

    assert_eq!(result, Err(TrustAuditError::EmptyEventId));
}

#[test]
fn unsupported_version_is_rejected_by_validation() {
    let mut value = serde_json::to_value(registration_event())
        .expect("event serialization should succeed");

    value["version"] = serde_json::json!(42);

    let event: TrustAuditEvent =
        serde_json::from_value(value)
            .expect("event structure should deserialize");

    assert_eq!(
        event.validate(),
        Err(TrustAuditError::UnsupportedVersion(42))
    );
}

#[test]
fn distinct_events_can_reference_the_same_signer() {
    let signer = fingerprint(75);

    let registered = TrustAuditEvent::new(
        "event-register",
        100,
        TrustAuditAction::SignerRegistered,
        TrustAuditOutcome::Success,
        signer.clone(),
        TrustAuditDetail::registry_change(
            None,
            Some(TrustLevel::Trusted),
        ),
    )
    .unwrap();

    let revoked = TrustAuditEvent::new(
        "event-revoke",
        200,
        TrustAuditAction::SignerRevoked,
        TrustAuditOutcome::Success,
        signer.clone(),
        TrustAuditDetail::registry_change(
            Some(TrustLevel::Trusted),
            Some(TrustLevel::Revoked),
        ),
    )
    .unwrap();

    assert_eq!(registered.fingerprint(), revoked.fingerprint());
    assert_ne!(registered.event_id(), revoked.event_id());
    assert_ne!(registered.timestamp_unix_ms(), revoked.timestamp_unix_ms());
}
