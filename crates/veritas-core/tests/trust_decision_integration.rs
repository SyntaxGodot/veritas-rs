use ed25519_dalek::SigningKey;
use veritas_core::key_fingerprint::KeyFingerprint;
use veritas_core::public_key_validation::ValidatedPublicKey;
use veritas_core::trust_decision::{
    CryptographicStatus, OverallDecision, TrustDecision,
    TrustDecisionError,
};
use veritas_core::trust_policy::{
    TrustEvaluation, TrustPolicy, TrustRejectionReason, TrustWarning,
};
use veritas_core::trusted_signer_registry::TrustedSignerRegistry;

fn validated_key(seed: u8) -> ValidatedPublicKey {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);

    ValidatedPublicKey::try_from(
        signing_key.verifying_key().to_bytes().as_slice(),
    )
    .expect("test public key should be valid")
}

fn fingerprint(seed: u8) -> KeyFingerprint {
    validated_key(seed).fingerprint().clone()
}

#[test]
fn trusted_signer_with_valid_signature_is_accepted() {
    let key = validated_key(61);
    let key_fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "trusted-researcher").unwrap();

    let trust = TrustPolicy::strict()
        .evaluate(&registry, &key_fingerprint);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::Valid,
        trust,
    );

    assert_eq!(decision.overall(), OverallDecision::Accepted);
    assert!(decision.is_accepted());
    assert!(decision.ensure_accepted().is_ok());
}

#[test]
fn unknown_signer_is_rejected_under_strict_policy() {
    let key_fingerprint = fingerprint(62);
    let registry = TrustedSignerRegistry::new();

    let trust = TrustPolicy::strict()
        .evaluate(&registry, &key_fingerprint);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::Valid,
        trust,
    );

    assert_eq!(decision.overall(), OverallDecision::Rejected);
    assert_eq!(
        decision.ensure_accepted(),
        Err(TrustDecisionError::SignerNotTrusted(
            TrustRejectionReason::UnknownSigner
        ))
    );
}

#[test]
fn unknown_signer_can_be_accepted_with_warning() {
    let key_fingerprint = fingerprint(63);
    let registry = TrustedSignerRegistry::new();

    let trust = TrustPolicy::allow_unknown_with_warning()
        .evaluate(&registry, &key_fingerprint);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::Valid,
        trust,
    );

    assert_eq!(
        decision.overall(),
        OverallDecision::AcceptedWithWarning
    );
    assert_eq!(
        decision.warning(),
        Some(TrustWarning::UnknownSigner)
    );
    assert!(decision.ensure_accepted().is_ok());
}

#[test]
fn revoked_signer_is_rejected() {
    let key = validated_key(64);
    let key_fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "revoked-researcher").unwrap();
    registry.revoke(&key_fingerprint).unwrap();

    let trust = TrustPolicy::allow_unknown_with_warning()
        .evaluate(&registry, &key_fingerprint);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::Valid,
        trust,
    );

    assert_eq!(decision.overall(), OverallDecision::Rejected);
    assert_eq!(
        decision.ensure_accepted(),
        Err(TrustDecisionError::SignerNotTrusted(
            TrustRejectionReason::RevokedSigner
        ))
    );
}

#[test]
fn invalid_signature_is_rejected_for_trusted_signer() {
    let key = validated_key(65);
    let key_fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "trusted-but-invalid-signature").unwrap();

    let trust = TrustPolicy::strict()
        .evaluate(&registry, &key_fingerprint);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::Invalid,
        trust,
    );

    assert_eq!(decision.overall(), OverallDecision::Rejected);
    assert_eq!(
        decision.ensure_accepted(),
        Err(TrustDecisionError::CryptographicVerificationFailed)
    );
}

#[test]
fn unchecked_signature_remains_inconclusive() {
    let key_fingerprint = fingerprint(66);

    let decision = TrustDecision::evaluate(
        key_fingerprint,
        CryptographicStatus::NotChecked,
        TrustEvaluation::Accepted,
    );

    assert_eq!(decision.overall(), OverallDecision::Inconclusive);
    assert!(!decision.is_accepted());
    assert_eq!(
        decision.ensure_accepted(),
        Err(TrustDecisionError::CryptographicVerificationNotPerformed)
    );
}

#[test]
fn trust_warning_does_not_override_invalid_signature() {
    let decision = TrustDecision::evaluate(
        fingerprint(67),
        CryptographicStatus::Invalid,
        TrustEvaluation::AcceptedWithWarning(
            TrustWarning::UnknownSigner,
        ),
    );

    assert_eq!(decision.overall(), OverallDecision::Rejected);
    assert!(!decision.is_accepted());
}

#[test]
fn trust_registry_is_not_modified_by_decision_evaluation() {
    let key_fingerprint = fingerprint(68);
    let registry = TrustedSignerRegistry::new();

    let _ = TrustPolicy::strict()
        .evaluate(&registry, &key_fingerprint);

    assert!(registry.is_empty());
}

#[test]
fn different_signers_receive_independent_decisions() {
    let first_key = validated_key(69);
    let second_key = validated_key(70);

    let first_fingerprint = first_key.fingerprint().clone();
    let second_fingerprint = second_key.fingerprint().clone();

    let mut registry = TrustedSignerRegistry::new();
    registry.register(&first_key, "first").unwrap();

    let first_trust =
        TrustPolicy::strict().evaluate(&registry, &first_fingerprint);
    let second_trust =
        TrustPolicy::strict().evaluate(&registry, &second_fingerprint);

    let first_decision = TrustDecision::evaluate(
        first_fingerprint,
        CryptographicStatus::Valid,
        first_trust,
    );

    let second_decision = TrustDecision::evaluate(
        second_fingerprint,
        CryptographicStatus::Valid,
        second_trust,
    );

    assert_eq!(first_decision.overall(), OverallDecision::Accepted);
    assert_eq!(second_decision.overall(), OverallDecision::Rejected);
}
