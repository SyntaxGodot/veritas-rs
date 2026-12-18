use ed25519_dalek::SigningKey;
use veritas_core::public_key_validation::ValidatedPublicKey;
use veritas_core::trusted_signer_registry::{
    RegistryError, TrustDecision, TrustLevel, TrustedSignerRegistry,
};

fn validated_key(seed: u8) -> ValidatedPublicKey {
    let signing_key = SigningKey::from_bytes(&[seed; 32]);

    ValidatedPublicKey::try_from(
        signing_key.verifying_key().to_bytes().as_slice(),
    )
    .expect("test public key should be valid")
}

#[test]
fn registers_a_validated_signer() {
    let key = validated_key(21);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "veritas-research").unwrap();

    let signer = registry
        .get(&fingerprint)
        .expect("registered signer should exist");

    assert_eq!(signer.label(), "veritas-research");
    assert_eq!(signer.level(), TrustLevel::Trusted);
    assert_eq!(
        registry.decision(&fingerprint),
        TrustDecision::Trusted
    );
}

#[test]
fn rejects_duplicate_signer_registration() {
    let key = validated_key(22);
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "first-registration").unwrap();

    let result = registry.register(&key, "second-registration");

    assert_eq!(result, Err(RegistryError::SignerAlreadyRegistered));
    assert_eq!(registry.len(), 1);
}

#[test]
fn rejects_whitespace_only_labels() {
    let key = validated_key(23);
    let mut registry = TrustedSignerRegistry::new();

    let result = registry.register(&key, "   ");

    assert_eq!(result, Err(RegistryError::EmptyLabel));
    assert!(registry.is_empty());
}

#[test]
fn revokes_a_registered_signer() {
    let key = validated_key(24);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "revocation-test").unwrap();
    registry.revoke(&fingerprint).unwrap();

    assert_eq!(
        registry.decision(&fingerprint),
        TrustDecision::Revoked
    );
    assert!(!registry.is_trusted(&fingerprint));
}

#[test]
fn restores_a_revoked_signer() {
    let key = validated_key(25);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "restoration-test").unwrap();
    registry.revoke(&fingerprint).unwrap();
    registry.restore(&fingerprint).unwrap();

    assert_eq!(
        registry.decision(&fingerprint),
        TrustDecision::Trusted
    );
    assert!(registry.is_trusted(&fingerprint));
}

#[test]
fn unknown_signer_is_not_trusted() {
    let key = validated_key(26);
    let registry = TrustedSignerRegistry::new();

    assert_eq!(
        registry.decision(key.fingerprint()),
        TrustDecision::Unknown
    );
    assert!(!registry.is_trusted(key.fingerprint()));
}

#[test]
fn removes_a_registered_signer() {
    let key = validated_key(27);
    let fingerprint = key.fingerprint().clone();
    let mut registry = TrustedSignerRegistry::new();

    registry.register(&key, "removal-test").unwrap();

    let removed = registry.remove(&fingerprint).unwrap();

    assert_eq!(removed.label(), "removal-test");
    assert_eq!(
        registry.decision(&fingerprint),
        TrustDecision::Unknown
    );
    assert!(registry.is_empty());
}

#[test]
fn cannot_revoke_an_unknown_signer() {
    let key = validated_key(28);
    let mut registry = TrustedSignerRegistry::new();

    assert_eq!(
        registry.revoke(key.fingerprint()),
        Err(RegistryError::SignerNotFound)
    );
}

#[test]
fn cannot_restore_an_unknown_signer() {
    let key = validated_key(29);
    let mut registry = TrustedSignerRegistry::new();

    assert_eq!(
        registry.restore(key.fingerprint()),
        Err(RegistryError::SignerNotFound)
    );
}

#[test]
fn different_keys_have_independent_trust_decisions() {
    let first_key = validated_key(30);
    let second_key = validated_key(31);

    let first_fingerprint = first_key.fingerprint().clone();
    let second_fingerprint = second_key.fingerprint().clone();

    let mut registry = TrustedSignerRegistry::new();

    registry.register(&first_key, "first").unwrap();
    registry.register(&second_key, "second").unwrap();

    registry.revoke(&first_fingerprint).unwrap();

    assert_eq!(
        registry.decision(&first_fingerprint),
        TrustDecision::Revoked
    );
    assert_eq!(
        registry.decision(&second_fingerprint),
        TrustDecision::Trusted
    );
}
