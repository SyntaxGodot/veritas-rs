use std::fmt;

use crate::audit_anchor::{AnchorProvider, AuditAnchor, AuditAnchorError};
use crate::signed_audit_checkpoint::SignedAuditCheckpoint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorReceipt {
    anchor: AuditAnchor,
}

impl AnchorReceipt {
    pub fn new(anchor: AuditAnchor) -> Result<Self, AnchorProviderError> {
        anchor
            .validate()
            .map_err(AnchorProviderError::InvalidAnchor)?;

        Ok(Self { anchor })
    }

    pub fn anchor(&self) -> &AuditAnchor {
        &self.anchor
    }

    pub fn into_anchor(self) -> AuditAnchor {
        self.anchor
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorProviderError {
    InvalidAnchor(AuditAnchorError),
    ProviderMismatch,
    CheckpointMismatch,
    NotFound(String),
    PublicationFailed(String),
    VerificationFailed(String),
    UnsupportedOperation(String),
}

impl fmt::Display for AnchorProviderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAnchor(error) => {
                write!(formatter, "invalid anchor: {error}")
            }
            Self::ProviderMismatch => {
                write!(formatter, "anchor provider does not match implementation")
            }
            Self::CheckpointMismatch => {
                write!(formatter, "anchored checkpoint does not match requested checkpoint")
            }
            Self::NotFound(reference) => {
                write!(formatter, "anchor not found: {reference}")
            }
            Self::PublicationFailed(message) => {
                write!(formatter, "anchor publication failed: {message}")
            }
            Self::VerificationFailed(message) => {
                write!(formatter, "anchor verification failed: {message}")
            }
            Self::UnsupportedOperation(message) => {
                write!(formatter, "unsupported anchor operation: {message}")
            }
        }
    }
}

impl std::error::Error for AnchorProviderError {}

pub trait AuditAnchorProvider: Send + Sync {
    fn provider(&self) -> AnchorProvider;

    fn publish(
        &self,
        checkpoint: &SignedAuditCheckpoint,
        anchor_id: &str,
        anchored_at_unix_ms: u64,
    ) -> Result<AnchorReceipt, AnchorProviderError>;

    fn retrieve(
        &self,
        external_reference: &str,
    ) -> Result<AnchorReceipt, AnchorProviderError>;

    fn verify(
        &self,
        checkpoint: &SignedAuditCheckpoint,
        receipt: &AnchorReceipt,
    ) -> Result<(), AnchorProviderError> {
        checkpoint
            .verify()
            .map_err(|error| {
                AnchorProviderError::VerificationFailed(error.to_string())
            })?;

        receipt
            .anchor()
            .validate()
            .map_err(AnchorProviderError::InvalidAnchor)?;

        if receipt.anchor().provider() != &self.provider() {
            return Err(AnchorProviderError::ProviderMismatch);
        }

        let matches = receipt
            .anchor()
            .matches_checkpoint(checkpoint)
            .map_err(AnchorProviderError::InvalidAnchor)?;

        if !matches {
            return Err(AnchorProviderError::CheckpointMismatch);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_chain::AuditChain;
    use crate::audit_checkpoint::AuditCheckpoint;
    use crate::audit_anchor::AnchorProvider;
    use ed25519_dalek::SigningKey;
    use std::sync::Mutex;

    struct MemoryAnchorProvider {
        records: Mutex<Vec<AnchorReceipt>>,
    }

    impl MemoryAnchorProvider {
        fn new() -> Self {
            Self {
                records: Mutex::new(Vec::new()),
            }
        }
    }

    impl AuditAnchorProvider for MemoryAnchorProvider {
        fn provider(&self) -> AnchorProvider {
            AnchorProvider::Custom("memory-test".to_owned())
        }

        fn publish(
            &self,
            checkpoint: &SignedAuditCheckpoint,
            anchor_id: &str,
            anchored_at_unix_ms: u64,
        ) -> Result<AnchorReceipt, AnchorProviderError> {
            checkpoint
                .verify()
                .map_err(|error| {
                    AnchorProviderError::PublicationFailed(error.to_string())
                })?;

            let anchor = AuditAnchor::create(
                anchor_id,
                self.provider(),
                format!("memory://{anchor_id}"),
                checkpoint,
                anchored_at_unix_ms,
            )
            .map_err(AnchorProviderError::InvalidAnchor)?;

            let receipt = AnchorReceipt::new(anchor)?;

            self.records
                .lock()
                .map_err(|_| {
                    AnchorProviderError::PublicationFailed(
                        "memory provider lock poisoned".to_owned(),
                    )
                })?
                .push(receipt.clone());

            Ok(receipt)
        }

        fn retrieve(
            &self,
            external_reference: &str,
        ) -> Result<AnchorReceipt, AnchorProviderError> {
            let records = self.records.lock().map_err(|_| {
                AnchorProviderError::VerificationFailed(
                    "memory provider lock poisoned".to_owned(),
                )
            })?;

            records
                .iter()
                .find(|receipt| {
                    receipt.anchor().external_reference() == external_reference
                })
                .cloned()
                .ok_or_else(|| {
                    AnchorProviderError::NotFound(
                        external_reference.to_owned(),
                    )
                })
        }
    }

    fn signed_checkpoint() -> SignedAuditCheckpoint {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();

        let key = SigningKey::from_bytes(&[51; 32]);

        SignedAuditCheckpoint::sign(checkpoint, &key).unwrap()
    }

    #[test]
    fn publishes_and_retrieves_checkpoint() {
        let provider = MemoryAnchorProvider::new();
        let checkpoint = signed_checkpoint();

        let receipt = provider
            .publish(&checkpoint, "test-001", 1_800_000_000_000)
            .unwrap();

        let retrieved = provider
            .retrieve(receipt.anchor().external_reference())
            .unwrap();

        assert_eq!(retrieved, receipt);
    }

    #[test]
    fn verifies_published_checkpoint() {
        let provider = MemoryAnchorProvider::new();
        let checkpoint = signed_checkpoint();

        let receipt = provider
            .publish(&checkpoint, "test-002", 1_800_000_000_001)
            .unwrap();

        assert!(provider.verify(&checkpoint, &receipt).is_ok());
    }

    #[test]
    fn rejects_different_checkpoint() {
        let provider = MemoryAnchorProvider::new();
        let first = signed_checkpoint();
        let second = signed_checkpoint();

        let receipt = provider
            .publish(&first, "test-003", 1_800_000_000_002)
            .unwrap();

        assert_eq!(
            provider.verify(&second, &receipt),
            Err(AnchorProviderError::CheckpointMismatch)
        );
    }

    #[test]
    fn rejects_wrong_provider() {
        let provider = MemoryAnchorProvider::new();
        let checkpoint = signed_checkpoint();

        let anchor = AuditAnchor::create(
            "test-004",
            AnchorProvider::GitRepository,
            "git:commit-004",
            &checkpoint,
            1_800_000_000_003,
        )
        .unwrap();

        let receipt = AnchorReceipt::new(anchor).unwrap();

        assert_eq!(
            provider.verify(&checkpoint, &receipt),
            Err(AnchorProviderError::ProviderMismatch)
        );
    }

    #[test]
    fn reports_missing_reference() {
        let provider = MemoryAnchorProvider::new();

        assert_eq!(
            provider.retrieve("memory://missing"),
            Err(AnchorProviderError::NotFound(
                "memory://missing".to_owned()
            ))
        );
    }
}
