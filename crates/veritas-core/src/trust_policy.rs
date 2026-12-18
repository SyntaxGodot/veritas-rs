use crate::key_fingerprint::KeyFingerprint;
use crate::trusted_signer_registry::{
    TrustDecision, TrustedSignerRegistry,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownSignerPolicy {
    Reject,
    AllowWithWarning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedSignerPolicy {
    AlwaysReject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustPolicy {
    unknown_signer: UnknownSignerPolicy,
    revoked_signer: RevokedSignerPolicy,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl TrustPolicy {
    pub const fn strict() -> Self {
        Self {
            unknown_signer: UnknownSignerPolicy::Reject,
            revoked_signer: RevokedSignerPolicy::AlwaysReject,
        }
    }

    pub const fn allow_unknown_with_warning() -> Self {
        Self {
            unknown_signer: UnknownSignerPolicy::AllowWithWarning,
            revoked_signer: RevokedSignerPolicy::AlwaysReject,
        }
    }

    pub const fn unknown_signer_policy(&self) -> UnknownSignerPolicy {
        self.unknown_signer
    }

    pub const fn revoked_signer_policy(&self) -> RevokedSignerPolicy {
        self.revoked_signer
    }

    pub fn evaluate(
        &self,
        registry: &TrustedSignerRegistry,
        fingerprint: &KeyFingerprint,
    ) -> TrustEvaluation {
        match registry.decision(fingerprint) {
            TrustDecision::Trusted => TrustEvaluation::Accepted,
            TrustDecision::Revoked => TrustEvaluation::Rejected(
                TrustRejectionReason::RevokedSigner,
            ),
            TrustDecision::Unknown => match self.unknown_signer {
                UnknownSignerPolicy::Reject => TrustEvaluation::Rejected(
                    TrustRejectionReason::UnknownSigner,
                ),
                UnknownSignerPolicy::AllowWithWarning => {
                    TrustEvaluation::AcceptedWithWarning(
                        TrustWarning::UnknownSigner,
                    )
                }
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustWarning {
    UnknownSigner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRejectionReason {
    UnknownSigner,
    RevokedSigner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustEvaluation {
    Accepted,
    AcceptedWithWarning(TrustWarning),
    Rejected(TrustRejectionReason),
}

impl TrustEvaluation {
    pub fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::AcceptedWithWarning(_)
        )
    }

    pub fn warning(&self) -> Option<TrustWarning> {
        match self {
            Self::AcceptedWithWarning(warning) => Some(*warning),
            _ => None,
        }
    }

    pub fn rejection_reason(&self) -> Option<TrustRejectionReason> {
        match self {
            Self::Rejected(reason) => Some(*reason),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::public_key_validation::ValidatedPublicKey;
    use ed25519_dalek::SigningKey;

    fn validated_key(seed: u8) -> ValidatedPublicKey {
        let signing_key = SigningKey::from_bytes(&[seed; 32]);

        ValidatedPublicKey::try_from(
            signing_key.verifying_key().to_bytes().as_slice(),
        )
        .expect("test key should be valid")
    }

    #[test]
    fn default_policy_is_strict() {
        assert_eq!(
            TrustPolicy::default().unknown_signer_policy(),
            UnknownSignerPolicy::Reject
        );
    }

    #[test]
    fn trusted_signer_is_accepted() {
        let key = validated_key(41);
        let fingerprint = key.fingerprint().clone();
        let mut registry = TrustedSignerRegistry::new();
        registry.register(&key, "trusted").unwrap();

        let result = TrustPolicy::strict().evaluate(
            &registry,
            &fingerprint,
        );

        assert_eq!(result, TrustEvaluation::Accepted);
        assert!(result.is_accepted());
    }

    #[test]
    fn strict_policy_rejects_unknown_signer() {
        let key = validated_key(42);
        let registry = TrustedSignerRegistry::new();

        let result = TrustPolicy::strict().evaluate(
            &registry,
            key.fingerprint(),
        );

        assert_eq!(
            result,
            TrustEvaluation::Rejected(
                TrustRejectionReason::UnknownSigner
            )
        );
        assert!(!result.is_accepted());
    }

    #[test]
    fn permissive_policy_warns_about_unknown_signer() {
        let key = validated_key(43);
        let registry = TrustedSignerRegistry::new();

        let result = TrustPolicy::allow_unknown_with_warning().evaluate(
            &registry,
            key.fingerprint(),
        );

        assert_eq!(
            result,
            TrustEvaluation::AcceptedWithWarning(
                TrustWarning::UnknownSigner
            )
        );
        assert!(result.is_accepted());
        assert_eq!(
            result.warning(),
            Some(TrustWarning::UnknownSigner)
        );
    }

    #[test]
    fn revoked_signer_is_always_rejected() {
        let key = validated_key(44);
        let fingerprint = key.fingerprint().clone();
        let mut registry = TrustedSignerRegistry::new();

        registry.register(&key, "revoked").unwrap();
        registry.revoke(&fingerprint).unwrap();

        let result = TrustPolicy::allow_unknown_with_warning().evaluate(
            &registry,
            &fingerprint,
        );

        assert_eq!(
            result,
            TrustEvaluation::Rejected(
                TrustRejectionReason::RevokedSigner
            )
        );
    }

    #[test]
    fn rejection_reason_is_available() {
        let key = validated_key(45);
        let registry = TrustedSignerRegistry::new();

        let result = TrustPolicy::strict().evaluate(
            &registry,
            key.fingerprint(),
        );

        assert_eq!(
            result.rejection_reason(),
            Some(TrustRejectionReason::UnknownSigner)
        );
        assert_eq!(result.warning(), None);
    }
}
