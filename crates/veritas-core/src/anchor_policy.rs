use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::audit_anchor::{AnchorProvider, AuditAnchor};
use crate::anchor_verification::{
    AnchorVerificationReport,
    VerificationStatus,
};

pub const ANCHOR_POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnknownProviderPolicy {
    Reject,
    AllowWithWarning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerPolicy {
    AnyCryptographicallyValidSigner,
    AllowlistedSignersOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicy {
    version: u32,
    allowed_providers: BTreeSet<String>,
    trusted_signers: BTreeSet<String>,
    unknown_provider_policy: UnknownProviderPolicy,
    signer_policy: SignerPolicy,
    require_signature_verification: bool,
    require_checkpoint_match: bool,
    require_provider_verification: bool,
    minimum_anchor_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorPolicyWarning {
    UnknownProvider(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyRejection {
    UnsupportedPolicyVersion(u32),
    InvalidPolicy(String),
    ProviderNotAllowed(String),
    UnknownProvider(String),
    SignerNotTrusted(String),
    SignatureNotVerified,
    CheckpointNotMatched,
    ProviderNotVerified,
    InsufficientAnchors { required: usize, actual: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyDecision {
    Accepted,
    AcceptedWithWarnings(Vec<AnchorPolicyWarning>),
    Rejected(AnchorPolicyRejection),
}

impl std::fmt::Display for AnchorPolicyRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPolicyVersion(version) => {
                write!(formatter, "unsupported anchor policy version: {version}")
            }
            Self::InvalidPolicy(message) => {
                write!(formatter, "invalid anchor policy: {message}")
            }
            Self::ProviderNotAllowed(provider) => {
                write!(formatter, "provider is not allowed: {provider}")
            }
            Self::UnknownProvider(provider) => {
                write!(formatter, "unknown provider: {provider}")
            }
            Self::SignerNotTrusted(signer) => {
                write!(formatter, "signer is not trusted: {signer}")
            }
            Self::SignatureNotVerified => {
                write!(formatter, "checkpoint signature has not been verified")
            }
            Self::CheckpointNotMatched => {
                write!(formatter, "checkpoint does not match its anchor")
            }
            Self::ProviderNotVerified => {
                write!(formatter, "external provider verification has not passed")
            }
            Self::InsufficientAnchors { required, actual } => {
                write!(
                    formatter,
                    "insufficient anchors: required {required}, found {actual}"
                )
            }
        }
    }
}

impl std::error::Error for AnchorPolicyRejection {}

impl AnchorPolicy {
    pub fn strict() -> Self {
        Self {
            version: ANCHOR_POLICY_VERSION,
            allowed_providers: BTreeSet::new(),
            trusted_signers: BTreeSet::new(),
            unknown_provider_policy: UnknownProviderPolicy::Reject,
            signer_policy: SignerPolicy::AllowlistedSignersOnly,
            require_signature_verification: true,
            require_checkpoint_match: true,
            require_provider_verification: true,
            minimum_anchor_count: 1,
        }
    }

    pub fn permissive() -> Self {
        Self {
            version: ANCHOR_POLICY_VERSION,
            allowed_providers: BTreeSet::new(),
            trusted_signers: BTreeSet::new(),
            unknown_provider_policy: UnknownProviderPolicy::AllowWithWarning,
            signer_policy: SignerPolicy::AnyCryptographicallyValidSigner,
            require_signature_verification: true,
            require_checkpoint_match: true,
            require_provider_verification: false,
            minimum_anchor_count: 1,
        }
    }

    pub fn allow_provider(
        &mut self,
        provider: &AnchorProvider,
    ) {
        self.allowed_providers.insert(provider_identifier(provider));
    }

    pub fn trust_signer(&mut self, fingerprint: impl Into<String>) {
        self.trusted_signers.insert(fingerprint.into());
    }

    pub fn evaluate(
        &self,
        anchor: &AuditAnchor,
        report: &AnchorVerificationReport,
        anchor_count: usize,
    ) -> AnchorPolicyDecision {
        if self.version != ANCHOR_POLICY_VERSION {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::UnsupportedPolicyVersion(self.version),
            );
        }

        if let Err(error) = anchor.validate() {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::InvalidPolicy(error.to_string()),
            );
        }

        if anchor_count < self.minimum_anchor_count {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::InsufficientAnchors {
                    required: self.minimum_anchor_count,
                    actual: anchor_count,
                },
            );
        }

        let provider = provider_identifier(anchor.provider());

        let mut warnings = Vec::new();

        if !self.allowed_providers.is_empty()
            && !self.allowed_providers.contains(&provider)
        {
            match self.unknown_provider_policy {
                UnknownProviderPolicy::Reject => {
                    return AnchorPolicyDecision::Rejected(
                        AnchorPolicyRejection::ProviderNotAllowed(provider),
                    );
                }
                UnknownProviderPolicy::AllowWithWarning => {
                    warnings.push(
                        AnchorPolicyWarning::UnknownProvider(provider),
                    );
                }
            }
        }

        if self.require_signature_verification
            && report.signature_status() != VerificationStatus::Passed
        {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::SignatureNotVerified,
            );
        }

        if self.require_checkpoint_match
            && report.checkpoint_status() != VerificationStatus::Passed
        {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::CheckpointNotMatched,
            );
        }

        if self.require_provider_verification
            && report.provider_status() != VerificationStatus::Passed
        {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::ProviderNotVerified,
            );
        }

        if self.signer_policy == SignerPolicy::AllowlistedSignersOnly
            && !self.trusted_signers.contains(anchor.signer_fingerprint())
        {
            return AnchorPolicyDecision::Rejected(
                AnchorPolicyRejection::SignerNotTrusted(
                    anchor.signer_fingerprint().to_owned(),
                ),
            );
        }

        if warnings.is_empty() {
            AnchorPolicyDecision::Accepted
        } else {
            AnchorPolicyDecision::AcceptedWithWarnings(warnings)
        }
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyRejection> {
        if self.version != ANCHOR_POLICY_VERSION {
            return Err(
                AnchorPolicyRejection::UnsupportedPolicyVersion(self.version)
            );
        }

        if self.minimum_anchor_count == 0 {
            return Err(AnchorPolicyRejection::InvalidPolicy(
                "minimum anchor count must be at least one".to_owned(),
            ));
        }

        if self
            .trusted_signers
            .iter()
            .any(|fingerprint| fingerprint.trim().is_empty())
        {
            return Err(AnchorPolicyRejection::InvalidPolicy(
                "trusted signer fingerprints cannot be empty".to_owned(),
            ));
        }

        if self
            .allowed_providers
            .iter()
            .any(|provider| provider.trim().is_empty())
        {
            return Err(AnchorPolicyRejection::InvalidPolicy(
                "allowed provider identifiers cannot be empty".to_owned(),
            ));
        }

        Ok(())
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn minimum_anchor_count(&self) -> usize {
        self.minimum_anchor_count
    }

    pub fn allowed_providers(&self) -> &BTreeSet<String> {
        &self.allowed_providers
    }

    pub fn trusted_signers(&self) -> &BTreeSet<String> {
        &self.trusted_signers
    }
}

pub fn provider_identifier(provider: &AnchorProvider) -> String {
    match provider {
        AnchorProvider::GitRepository => "git_repository".to_owned(),
        AnchorProvider::TransparencyLog => "transparency_log".to_owned(),
        AnchorProvider::TimestampAuthority => "timestamp_authority".to_owned(),
        AnchorProvider::ImmutableObjectStorage => {
            "immutable_object_storage".to_owned()
        }
        AnchorProvider::Custom(name) => format!("custom:{name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_requires_trusted_signer() {
        let policy = AnchorPolicy::strict();

        assert_eq!(
            policy.signer_policy,
            SignerPolicy::AllowlistedSignersOnly
        );
        assert!(policy.require_signature_verification);
        assert!(policy.require_checkpoint_match);
        assert!(policy.require_provider_verification);
    }

    #[test]
    fn permissive_policy_allows_unknown_provider_with_warning() {
        let policy = AnchorPolicy::permissive();

        assert_eq!(
            policy.unknown_provider_policy,
            UnknownProviderPolicy::AllowWithWarning
        );
        assert_eq!(
            policy.signer_policy,
            SignerPolicy::AnyCryptographicallyValidSigner
        );
    }

    #[test]
    fn provider_identifiers_are_stable() {
        assert_eq!(
            provider_identifier(&AnchorProvider::GitRepository),
            "git_repository"
        );

        assert_eq!(
            provider_identifier(&AnchorProvider::Custom("example".to_owned())),
            "custom:example"
        );
    }

    #[test]
    fn validates_default_policies() {
        assert!(AnchorPolicy::strict().validate().is_ok());
        assert!(AnchorPolicy::permissive().validate().is_ok());
    }

    #[test]
    fn rejects_zero_minimum_anchor_count() {
        let mut policy = AnchorPolicy::strict();
        policy.minimum_anchor_count = 0;

        assert!(policy.validate().is_err());
    }

    #[test]
    fn allow_provider_records_provider_identifier() {
        let mut policy = AnchorPolicy::strict();

        policy.allow_provider(&AnchorProvider::GitRepository);

        assert!(
            policy.allowed_providers().contains("git_repository")
        );
    }

    #[test]
    fn trust_signer_records_fingerprint() {
        let mut policy = AnchorPolicy::strict();

        policy.trust_signer("v1:ed25519:example");

        assert!(
            policy
                .trusted_signers()
                .contains("v1:ed25519:example")
        );
    }
}
