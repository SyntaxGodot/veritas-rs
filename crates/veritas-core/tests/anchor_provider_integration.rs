use ed25519_dalek::SigningKey;
use std::sync::Mutex;

use veritas_core::audit_anchor::{
    AnchorProvider,
    AuditAnchor,
};
use veritas_core::audit_chain::AuditChain;
use veritas_core::audit_checkpoint::AuditCheckpoint;
use veritas_core::anchor_provider::{
    AnchorProviderError,
    AnchorReceipt,
    AuditAnchorProvider,
};
use veritas_core::signed_audit_checkpoint::SignedAuditCheckpoint;

struct TestAnchorProvider {
    records: Mutex<Vec<AnchorReceipt>>,
}

impl TestAnchorProvider {
    fn new() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
        }
    }
}

impl AuditAnchorProvider for TestAnchorProvider {
    fn provider(&self) -> AnchorProvider {
        AnchorProvider::Custom("integration-test".to_owned())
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
            format!("test-anchor://{anchor_id}"),
            checkpoint,
            anchored_at_unix_ms,
        )
        .map_err(AnchorProviderError::InvalidAnchor)?;

        let receipt = AnchorReceipt::new(anchor)?;

        self.records
            .lock()
            .map_err(|_| {
                AnchorProviderError::PublicationFailed(
                    "test provider lock poisoned".to_owned(),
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
                "test provider lock poisoned".to_owned(),
            )
        })?;

        records
            .iter()
            .find(|receipt| {
                receipt.anchor().external_reference() == external_reference
            })
            .cloned()
            .ok_or_else(|| {
                AnchorProviderError::NotFound(external_reference.to_owned())
            })
    }
}

fn signed_checkpoint(seed: u8) -> SignedAuditCheckpoint {
    let chain = AuditChain::new();
    let checkpoint = AuditCheckpoint::create(&chain).unwrap();
    let key = SigningKey::from_bytes(&[seed; 32]);

    SignedAuditCheckpoint::sign(checkpoint, &key).unwrap()
}

#[test]
fn publishes_checkpoint_and_returns_receipt() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(61);

    let receipt = provider
        .publish(&checkpoint, "integration-001", 1_800_000_000_000)
        .unwrap();

    assert_eq!(
        receipt.anchor().anchor_id(),
        "integration-001"
    );
    assert_eq!(
        receipt.anchor().provider(),
        &AnchorProvider::Custom("integration-test".to_owned())
    );
}

#[test]
fn retrieves_published_receipt() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(62);

    let published = provider
        .publish(&checkpoint, "integration-002", 1_800_000_000_001)
        .unwrap();

    let retrieved = provider
        .retrieve(published.anchor().external_reference())
        .unwrap();

    assert_eq!(published, retrieved);
}

#[test]
fn rejects_unknown_external_reference() {
    let provider = TestAnchorProvider::new();

    assert_eq!(
        provider.retrieve("test-anchor://unknown"),
        Err(AnchorProviderError::NotFound(
            "test-anchor://unknown".to_owned()
        ))
    );
}

#[test]
fn verifies_checkpoint_against_receipt() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(63);

    let receipt = provider
        .publish(&checkpoint, "integration-003", 1_800_000_000_002)
        .unwrap();

    assert!(provider.verify(&checkpoint, &receipt).is_ok());
}

#[test]
fn rejects_receipt_for_another_checkpoint() {
    let provider = TestAnchorProvider::new();
    let first = signed_checkpoint(64);
    let second = signed_checkpoint(65);

    let receipt = provider
        .publish(&first, "integration-004", 1_800_000_000_003)
        .unwrap();

    assert_eq!(
        provider.verify(&second, &receipt),
        Err(AnchorProviderError::CheckpointMismatch)
    );
}

#[test]
fn rejects_receipt_from_another_provider() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(66);

    let anchor = AuditAnchor::create(
        "integration-005",
        AnchorProvider::GitRepository,
        "git:commit-005",
        &checkpoint,
        1_800_000_000_004,
    )
    .unwrap();

    let receipt = AnchorReceipt::new(anchor).unwrap();

    assert_eq!(
        provider.verify(&checkpoint, &receipt),
        Err(AnchorProviderError::ProviderMismatch)
    );
}

#[test]
fn receipt_survives_serialization_round_trip() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(67);

    let receipt = provider
        .publish(&checkpoint, "integration-006", 1_800_000_000_005)
        .unwrap();

    let encoded = serde_json::to_vec(&receipt.anchor()).unwrap();
    let decoded: AuditAnchor = serde_json::from_slice(&encoded).unwrap();

    assert_eq!(decoded, *receipt.anchor());
    assert!(decoded.validate().is_ok());
}

#[test]
fn provider_verification_checks_checkpoint_signature() {
    let provider = TestAnchorProvider::new();
    let checkpoint = signed_checkpoint(68);

    let receipt = provider
        .publish(&checkpoint, "integration-007", 1_800_000_000_006)
        .unwrap();

    assert!(checkpoint.verify().is_ok());
    assert!(provider.verify(&checkpoint, &receipt).is_ok());
}

#[test]
fn multiple_checkpoints_can_be_anchored() {
    let provider = TestAnchorProvider::new();

    let first = signed_checkpoint(69);
    let second = signed_checkpoint(70);

    let first_receipt = provider
        .publish(&first, "integration-008", 1_800_000_000_007)
        .unwrap();

    let second_receipt = provider
        .publish(&second, "integration-009", 1_800_000_000_008)
        .unwrap();

    assert_ne!(
        first_receipt.anchor().signer_fingerprint(),
        second_receipt.anchor().signer_fingerprint()
    );

    assert!(provider.verify(&first, &first_receipt).is_ok());
    assert!(provider.verify(&second, &second_receipt).is_ok());
}
