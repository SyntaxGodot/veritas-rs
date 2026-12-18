use serde::{Deserialize, Serialize};

use crate::signed_audit_checkpoint::SignedAuditCheckpoint;

pub const AUDIT_ANCHOR_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorProvider {
    GitRepository,
    TransparencyLog,
    TimestampAuthority,
    ImmutableObjectStorage,
    Custom(String),
}

impl AnchorProvider {
    pub fn validate(&self) -> Result<(), AuditAnchorError> {
        if let Self::Custom(name) = self {
            if name.trim().is_empty() {
                return Err(AuditAnchorError::EmptyProviderName);
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchor {
    version: u32,
    anchor_id: String,
    provider: AnchorProvider,
    external_reference: String,
    checkpoint_hash: String,
    signer_fingerprint: String,
    anchored_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditAnchorError {
    UnsupportedVersion(u32),
    EmptyAnchorId,
    EmptyExternalReference,
    EmptyProviderName,
    InvalidCheckpointHash,
    InvalidSignerFingerprint,
    CheckpointSignatureInvalid(String),
}

impl std::fmt::Display for AuditAnchorError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported audit anchor version: {version}")
            }
            Self::EmptyAnchorId => write!(formatter, "anchor ID cannot be empty"),
            Self::EmptyExternalReference => {
                write!(formatter, "external reference cannot be empty")
            }
            Self::EmptyProviderName => {
                write!(formatter, "custom provider name cannot be empty")
            }
            Self::InvalidCheckpointHash => {
                write!(formatter, "invalid checkpoint hash")
            }
            Self::InvalidSignerFingerprint => {
                write!(formatter, "invalid signer fingerprint")
            }
            Self::CheckpointSignatureInvalid(message) => {
                write!(formatter, "checkpoint signature is invalid: {message}")
            }
        }
    }
}

impl std::error::Error for AuditAnchorError {}

impl AuditAnchor {
    pub fn create(
        anchor_id: impl Into<String>,
        provider: AnchorProvider,
        external_reference: impl Into<String>,
        signed_checkpoint: &SignedAuditCheckpoint,
        anchored_at_unix_ms: u64,
    ) -> Result<Self, AuditAnchorError> {
        signed_checkpoint
            .verify()
            .map_err(|error| {
                AuditAnchorError::CheckpointSignatureInvalid(error.to_string())
            })?;

        let anchor = Self {
            version: AUDIT_ANCHOR_VERSION,
            anchor_id: anchor_id.into(),
            provider,
            external_reference: external_reference.into(),
            checkpoint_hash: signed_checkpoint
                .checkpoint()
                .checkpoint_hash()
                .to_owned(),
            signer_fingerprint: signed_checkpoint
                .signer_fingerprint()
                .to_string(),
            anchored_at_unix_ms,
        };

        anchor.validate()?;

        Ok(anchor)
    }

    pub fn validate(&self) -> Result<(), AuditAnchorError> {
        if self.version != AUDIT_ANCHOR_VERSION {
            return Err(AuditAnchorError::UnsupportedVersion(self.version));
        }

        if self.anchor_id.trim().is_empty() {
            return Err(AuditAnchorError::EmptyAnchorId);
        }

        if self.external_reference.trim().is_empty() {
            return Err(AuditAnchorError::EmptyExternalReference);
        }

        self.provider.validate()?;

        if self.checkpoint_hash.len() != 64
            || !self
                .checkpoint_hash
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(AuditAnchorError::InvalidCheckpointHash);
        }

        if self.signer_fingerprint.trim().is_empty() {
            return Err(AuditAnchorError::InvalidSignerFingerprint);
        }

        Ok(())
    }

    pub fn matches_checkpoint(
        &self,
        signed_checkpoint: &SignedAuditCheckpoint,
    ) -> Result<bool, AuditAnchorError> {
        signed_checkpoint
            .verify()
            .map_err(|error| {
                AuditAnchorError::CheckpointSignatureInvalid(error.to_string())
            })?;

        self.validate()?;

        Ok(
            self.checkpoint_hash
                == signed_checkpoint.checkpoint().checkpoint_hash()
                && self.signer_fingerprint
                    == signed_checkpoint.signer_fingerprint().to_string(),
        )
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn anchor_id(&self) -> &str {
        &self.anchor_id
    }

    pub fn provider(&self) -> &AnchorProvider {
        &self.provider
    }

    pub fn external_reference(&self) -> &str {
        &self.external_reference
    }

    pub fn checkpoint_hash(&self) -> &str {
        &self.checkpoint_hash
    }

    pub fn signer_fingerprint(&self) -> &str {
        &self.signer_fingerprint
    }

    pub fn anchored_at_unix_ms(&self) -> u64 {
        self.anchored_at_unix_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::AuditChain;
    use crate::audit_checkpoint::AuditCheckpoint;
    use ed25519_dalek::SigningKey;

    fn signed_checkpoint() -> SignedAuditCheckpoint {
        let chain = AuditChain::new();
        let checkpoint = AuditCheckpoint::create(&chain).unwrap();
        let key = SigningKey::from_bytes(&[41; 32]);

        SignedAuditCheckpoint::sign(checkpoint, &key).unwrap()
    }

    #[test]
    fn creates_valid_anchor() {
        let signed = signed_checkpoint();

        let anchor = AuditAnchor::create(
            "anchor-001",
            AnchorProvider::TransparencyLog,
            "https://example.org/records/001",
            &signed,
            1_800_000_000_000,
        )
        .unwrap();

        assert!(anchor.validate().is_ok());
        assert!(anchor.matches_checkpoint(&signed).unwrap());
    }

    #[test]
    fn rejects_empty_anchor_id() {
        let signed = signed_checkpoint();

        let result = AuditAnchor::create(
            "",
            AnchorProvider::GitRepository,
            "commit:abc123",
            &signed,
            1,
        );

        assert_eq!(result, Err(AuditAnchorError::EmptyAnchorId));
    }

    #[test]
    fn rejects_empty_external_reference() {
        let signed = signed_checkpoint();

        let result = AuditAnchor::create(
            "anchor-002",
            AnchorProvider::GitRepository,
            "",
            &signed,
            1,
        );

        assert_eq!(
            result,
            Err(AuditAnchorError::EmptyExternalReference)
        );
    }

    #[test]
    fn rejects_empty_custom_provider() {
        assert_eq!(
            AnchorProvider::Custom(" ".to_owned()).validate(),
            Err(AuditAnchorError::EmptyProviderName)
        );
    }

    #[test]
    fn detects_checkpoint_mismatch() {
        let first = signed_checkpoint();

        let anchor = AuditAnchor::create(
            "anchor-003",
            AnchorProvider::ImmutableObjectStorage,
            "object://bucket/checkpoint-003",
            &first,
            2,
        )
        .unwrap();

        let other_key = SigningKey::from_bytes(&[42; 32]);
        let other_checkpoint = AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let other = SignedAuditCheckpoint::sign(
            other_checkpoint,
            &other_key,
        )
        .unwrap();

        assert!(!anchor.matches_checkpoint(&other).unwrap());
    }

    #[test]
    fn supports_json_round_trip() {
        let signed = signed_checkpoint();

        let anchor = AuditAnchor::create(
            "anchor-004",
            AnchorProvider::TimestampAuthority,
            "tsa:receipt-004",
            &signed,
            3,
        )
        .unwrap();

        let encoded = serde_json::to_vec(&anchor).unwrap();
        let decoded: AuditAnchor = serde_json::from_slice(&encoded).unwrap();

        assert_eq!(decoded, anchor);
        assert!(decoded.validate().is_ok());
    }
}
