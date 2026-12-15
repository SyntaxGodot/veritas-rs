use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Policy governing which archive signatures are trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveTrustPolicy {
    /// Explicitly trusted signing key identifiers.
    pub trusted_key_ids: BTreeSet<String>,

    /// Explicitly permitted signature algorithm identifiers.
    pub allowed_algorithms: BTreeSet<String>,

    /// Minimum accepted key strength in bits.
    pub minimum_key_strength_bits: u16,

    /// Whether archives without signatures may be accepted.
    pub allow_unsigned_archives: bool,

    /// Whether revoked keys must always be rejected.
    pub reject_revoked_keys: bool,
}

/// Metadata identifying a claimed archive signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureIdentity {
    /// Identifier of the signing key.
    pub key_id: String,

    /// Canonical signature algorithm identifier.
    pub algorithm_id: String,

    /// Reported key strength in bits.
    pub key_strength_bits: u16,

    /// Whether the key has been revoked.
    pub revoked: bool,
}

/// Result of evaluating archive trust metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustDecision {
    /// The supplied trust metadata satisfies the policy.
    Trusted {
        /// Trusted key identifier, when signed.
        key_id: Option<String>,
    },

    /// The archive was rejected by the trust policy.
    Rejected {
        /// Machine-readable rejection reason.
        reason: TrustRejectionReason,
    },
}

/// Reasons for rejecting archive trust metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustRejectionReason {
    /// No signature was supplied and unsigned archives are forbidden.
    MissingSignature,

    /// The signing key is not on the trusted allowlist.
    UntrustedKey,

    /// The signature algorithm is not permitted.
    UnsupportedAlgorithm,

    /// The key does not meet the minimum strength requirement.
    InsufficientKeyStrength,

    /// The signing key has been revoked.
    RevokedKey,

    /// Signature identity metadata is malformed.
    InvalidSignatureIdentity,
}

impl ArchiveTrustPolicy {
    /// Creates a policy that requires a trusted signature.
    pub fn new(
        trusted_key_ids: BTreeSet<String>,
        allowed_algorithms: BTreeSet<String>,
    ) -> Self {
        Self {
            trusted_key_ids,
            allowed_algorithms,
            minimum_key_strength_bits: 128,
            allow_unsigned_archives: false,
            reject_revoked_keys: true,
        }
    }

    /// Validates the policy configuration.
    pub fn validate(&self) -> Result<(), String> {
        if self.trusted_key_ids.is_empty() {
            return Err(
                "At least one trusted key identifier is required.".to_owned()
            );
        }

        if self.allowed_algorithms.is_empty() {
            return Err(
                "At least one signature algorithm must be allowed.".to_owned()
            );
        }

        if self.minimum_key_strength_bits < 128 {
            return Err(
                "Minimum key strength must be at least 128 bits.".to_owned()
            );
        }

        for key_id in &self.trusted_key_ids {
            if !valid_identifier(key_id) {
                return Err(format!(
                    "Invalid trusted key identifier: {key_id}"
                ));
            }
        }

        for algorithm in &self.allowed_algorithms {
            if !valid_identifier(algorithm) {
                return Err(format!(
                    "Invalid algorithm identifier: {algorithm}"
                ));
            }
        }

        Ok(())
    }

    /// Evaluates whether an archive's signature metadata is trusted.
    ///
    /// This method does not verify the cryptographic signature.
    /// A successful decision means only that the supplied identity
    /// satisfies this configured trust policy.
    pub fn evaluate(
        &self,
        identity: Option<&SignatureIdentity>,
    ) -> TrustDecision {
        if self.validate().is_err() {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::InvalidSignatureIdentity,
            };
        }

        let Some(identity) = identity else {
            return if self.allow_unsigned_archives {
                TrustDecision::Trusted { key_id: None }
            } else {
                TrustDecision::Rejected {
                    reason: TrustRejectionReason::MissingSignature,
                }
            };
        };

        if !valid_identifier(&identity.key_id)
            || !valid_identifier(&identity.algorithm_id)
            || identity.key_strength_bits == 0
        {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::InvalidSignatureIdentity,
            };
        }

        if self.reject_revoked_keys && identity.revoked {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::RevokedKey,
            };
        }

        if !self.trusted_key_ids.contains(&identity.key_id) {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::UntrustedKey,
            };
        }

        if !self.allowed_algorithms.contains(&identity.algorithm_id) {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::UnsupportedAlgorithm,
            };
        }

        if identity.key_strength_bits < self.minimum_key_strength_bits {
            return TrustDecision::Rejected {
                reason: TrustRejectionReason::InsufficientKeyStrength,
            };
        }

        TrustDecision::Trusted {
            key_id: Some(identity.key_id.clone()),
        }
    }
}

/// Checks an identifier for a conservative ASCII syntax.
fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || byte == b'_'
                || byte == b'-'
                || byte == b'.'
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> ArchiveTrustPolicy {
        ArchiveTrustPolicy::new(
            ["research-key-001".to_owned()]
                .into_iter()
                .collect(),
            ["ed25519".to_owned()]
                .into_iter()
                .collect(),
        )
    }

    fn sample_identity() -> SignatureIdentity {
        SignatureIdentity {
            key_id: "research-key-001".to_owned(),
            algorithm_id: "ed25519".to_owned(),
            key_strength_bits: 256,
            revoked: false,
        }
    }

    #[test]
    fn accepts_trusted_signature_identity() {
        let decision = sample_policy().evaluate(Some(&sample_identity()));

        assert_eq!(
            decision,
            TrustDecision::Trusted {
                key_id: Some("research-key-001".to_owned())
            }
        );
    }

    #[test]
    fn rejects_missing_signature_by_default() {
        let decision = sample_policy().evaluate(None);

        assert_eq!(
            decision,
            TrustDecision::Rejected {
                reason: TrustRejectionReason::MissingSignature
            }
        );
    }

    #[test]
    fn optionally_accepts_unsigned_archives() {
        let mut policy = sample_policy();
        policy.allow_unsigned_archives = true;

        assert_eq!(
            policy.evaluate(None),
            TrustDecision::Trusted { key_id: None }
        );
    }

    #[test]
    fn rejects_untrusted_key() {
        let mut identity = sample_identity();
        identity.key_id = "unknown-key".to_owned();

        assert_eq!(
            sample_policy().evaluate(Some(&identity)),
            TrustDecision::Rejected {
                reason: TrustRejectionReason::UntrustedKey
            }
        );
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let mut identity = sample_identity();
        identity.algorithm_id = "unknown-algorithm".to_owned();

        assert_eq!(
            sample_policy().evaluate(Some(&identity)),
            TrustDecision::Rejected {
                reason: TrustRejectionReason::UnsupportedAlgorithm
            }
        );
    }

    #[test]
    fn rejects_weak_key() {
        let mut identity = sample_identity();
        identity.key_strength_bits = 64;

        assert_eq!(
            sample_policy().evaluate(Some(&identity)),
            TrustDecision::Rejected {
                reason: TrustRejectionReason::InsufficientKeyStrength
            }
        );
    }

    #[test]
    fn rejects_revoked_key() {
        let mut identity = sample_identity();
        identity.revoked = true;

        assert_eq!(
            sample_policy().evaluate(Some(&identity)),
            TrustDecision::Rejected {
                reason: TrustRejectionReason::RevokedKey
            }
        );
    }

    #[test]
    fn rejects_invalid_key_identifier() {
        let mut identity = sample_identity();
        identity.key_id = "../untrusted".to_owned();

        assert_eq!(
            sample_policy().evaluate(Some(&identity)),
            TrustDecision::Rejected {
                reason: TrustRejectionReason::InvalidSignatureIdentity
            }
        );
    }

    #[test]
    fn rejects_policy_without_trusted_keys() {
        let policy = ArchiveTrustPolicy::new(
            BTreeSet::new(),
            ["ed25519".to_owned()].into_iter().collect(),
        );

        assert!(policy.validate().is_err());
    }

    #[test]
    fn rejects_policy_with_weak_minimum() {
        let mut policy = sample_policy();
        policy.minimum_key_strength_bits = 64;

        assert!(policy.validate().is_err());
    }

    #[test]
    fn serializes_policy() {
        let policy = sample_policy();

        let json = serde_json::to_string(&policy).unwrap();
        let restored: ArchiveTrustPolicy =
            serde_json::from_str(&json).unwrap();

        assert_eq!(policy, restored);
    }

    #[test]
    fn serializes_trust_decision() {
        let decision = sample_policy().evaluate(Some(&sample_identity()));

        let json = serde_json::to_string(&decision).unwrap();
        let restored: TrustDecision =
            serde_json::from_str(&json).unwrap();

        assert_eq!(decision, restored);
    }
}
