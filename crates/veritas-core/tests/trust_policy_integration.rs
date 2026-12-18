use ed25519_dalek::SigningKey;
use veritas_core::public_key_validation::ValidatedPublicKey;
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

#[test]
fn strict_policy_accepts_registered_signer() {
    let key = validated_key(51);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "approved-researcher").unwrap();

    let evaluation =
        TrustPolicy::strict().evaluate(&registry, &fingerprint);

    assert_eq!(evaluation, TrustEvaluation::Accepted);
    assert!(evaluation.is_accepted());
}

#[test]
fn strict_policy_rejects_unknown_signer() {
    let key = validated_key(52);
    let registry = TrustedSignerRegistry::new();

    let evaluation =
        TrustPolicy::strict().evaluate(&registry, key.fingerprint());

    assert_eq!(
        evaluation,
        TrustEvaluation::Rejected(
            TrustRejectionReason::UnknownSigner
        )
    );
    assert!(!evaluation.is_accepted());
}

#[test]
fn warning_policy_accepts_unknown_signer_with_warning() {
    let key = validated_key(53);
    let registry = TrustedSignerRegistry::new();

    let evaluation = TrustPolicy::allow_unknown_with_warning()
        .evaluate(&registry, key.fingerprint());

    assert_eq!(
        evaluation,
        TrustEvaluation::AcceptedWithWarning(
            TrustWarning::UnknownSigner
        )
    );
    assert_eq!(
        evaluation.warning(),
        Some(TrustWarning::UnknownSigner)
    );
}

#[test]
fn revoked_signer_is_rejected_by_strict_policy() {
    let key = validated_key(54);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "revoked-researcher").unwrap();
    registry.revoke(&fingerprint).unwrap();

    let evaluation =
        TrustPolicy::strict().evaluate(&registry, &fingerprint);

    assert_eq!(
        evaluation,
        TrustEvaluation::Rejected(
            TrustRejectionReason::RevokedSigner
        )
    );
}

#[test]
fn revoked_signer_is_rejected_by_warning_policy() {
    let key = validated_key(55);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "revoked-researcher").unwrap();
    registry.revoke(&fingerprint).unwrap();

    let evaluation = TrustPolicy::allow_unknown_with_warning()
        .evaluate(&registry, &fingerprint);

    assert_eq!(
        evaluation,
        TrustEvaluation::Rejected(
            TrustRejectionReason::RevokedSigner
        )
    );
}

#[test]
fn restoring_signer_allows_strict_policy_acceptance() {
    let key = validated_key(56);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "restored-researcher").unwrap();
    registry.revoke(&fingerprint).unwrap();
    registry.restore(&fingerprint).unwrap();

    let evaluation =
        TrustPolicy::strict().evaluate(&registry, &fingerprint);

    assert_eq!(evaluation, TrustEvaluation::Accepted);
}

#[test]
fn policy_does_not_change_registry_state() {
    let key = validated_key(57);
    let fingerprint = key.fingerprint().clone();
    let registry = TrustedSignerRegistry::new();

    let _ = TrustPolicy::allow_unknown_with_warning()
        .evaluate(&registry, &fingerprint);

    assert!(registry.is_empty());
}
