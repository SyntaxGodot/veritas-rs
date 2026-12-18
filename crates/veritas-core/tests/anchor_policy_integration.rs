use veritas_core::anchor_policy::{
    provider_identifier,
    AnchorPolicy,
    AnchorPolicyDecision,
    AnchorPolicyRejection,
    SignerPolicy,
    UnknownProviderPolicy,
};
use veritas_core::audit_anchor::AnchorProvider;

#[test]
fn strict_policy_rejects_unknown_provider_configuration() {
    let mut policy = AnchorPolicy::strict();

    policy.allow_provider(&AnchorProvider::GitRepository);

    assert!(
        policy
            .allowed_providers()
            .contains("git_repository")
    );

    assert!(
        !policy
            .allowed_providers()
            .contains("transparency_log")
    );
}

#[test]
fn strict_policy_requires_allowlisted_signers() {
    let policy = AnchorPolicy::strict();

    assert_eq!(
        policy.signer_policy,
        SignerPolicy::AllowlistedSignersOnly
    );

    assert!(policy.trusted_signers().is_empty());
}

#[test]
fn permissive_policy_accepts_any_valid_signer_configuration() {
    let policy = AnchorPolicy::permissive();

    assert_eq!(
        policy.signer_policy,
        SignerPolicy::AnyCryptographicallyValidSigner
    );

    assert_eq!(
        policy.unknown_provider_policy,
        UnknownProviderPolicy::AllowWithWarning
    );
}

#[test]
fn provider_identifiers_are_deterministic() {
    let providers = [
        (
            AnchorProvider::GitRepository,
            "git_repository",
        ),
        (
            AnchorProvider::TransparencyLog,
            "transparency_log",
        ),
        (
            AnchorProvider::TimestampAuthority,
            "timestamp_authority",
        ),
        (
            AnchorProvider::ImmutableObjectStorage,
            "immutable_object_storage",
        ),
        (
            AnchorProvider::Custom("research_archive".to_owned()),
            "custom:research_archive",
        ),
    ];

    for (provider, expected) in providers {
        assert_eq!(
            provider_identifier(&provider),
            expected
        );
    }
}

#[test]
fn trusted_signers_can_be_registered() {
    let mut policy = AnchorPolicy::strict();

    policy.trust_signer("fingerprint-alpha");
    policy.trust_signer("fingerprint-beta");

    assert_eq!(policy.trusted_signers().len(), 2);

    assert!(
        policy
            .trusted_signers()
            .contains("fingerprint-alpha")
    );
}

#[test]
fn duplicate_signers_are_deduplicated() {
    let mut policy = AnchorPolicy::strict();

    policy.trust_signer("fingerprint-alpha");
    policy.trust_signer("fingerprint-alpha");

    assert_eq!(policy.trusted_signers().len(), 1);
}

#[test]
fn invalid_zero_anchor_count_is_rejected() {
    let mut policy = AnchorPolicy::strict();

    policy.minimum_anchor_count = 0;

    let result = policy.validate();

    assert!(matches!(
        result,
        Err(AnchorPolicyRejection::InvalidPolicy(_))
    ));
}

#[test]
fn valid_default_policies_pass_validation() {
    assert!(AnchorPolicy::strict().validate().is_ok());
    assert!(AnchorPolicy::permissive().validate().is_ok());
}

#[test]
fn policy_version_is_supported() {
    assert_eq!(
        AnchorPolicy::strict().version(),
        1
    );
}

#[test]
fn minimum_anchor_count_defaults_to_one() {
    assert_eq!(
        AnchorPolicy::strict().minimum_anchor_count(),
        1
    );
}

#[test]
fn empty_provider_allowlist_is_preserved() {
    let policy = AnchorPolicy::strict();

    assert!(policy.allowed_providers().is_empty());
}

#[test]
fn empty_signer_allowlist_is_preserved() {
    let policy = AnchorPolicy::strict();

    assert!(policy.trusted_signers().is_empty());
}

#[test]
fn policy_decisions_support_rejection_details() {
    let decision = AnchorPolicyDecision::Rejected(
        AnchorPolicyRejection::ProviderNotAllowed(
            "transparency_log".to_owned(),
        ),
    );

    match decision {
        AnchorPolicyDecision::Rejected(reason) => {
            assert_eq!(
                reason.to_string(),
                "provider is not allowed: transparency_log"
            );
        }
        _ => panic!("expected rejected policy decision"),
    }
}
