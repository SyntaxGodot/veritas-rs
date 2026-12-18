use ed25519_dalek::SigningKey;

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
use veritas_core::anchor_verification::{
    AnchorVerificationReport,
    VerificationStatus,
};
use veritas_core::signed_audit_checkpoint::SignedAuditCheckpoint;

struct IntegrationProvider;

impl AuditAnchorProvider for IntegrationProvider {
    fn provider(&self) -> AnchorProvider {
        AnchorProvider::Custom("anchor-verification-integration".to_owned())
    }

    fn publish(
        &self,
        checkpoint: &SignedAuditCheckpoint,
        anchor_id: &str,
        timestamp: u64,
    ) -> Result<AnchorReceipt, AnchorProviderError> {
        let anchor = AuditAnchor::create(
            anchor_id,
            self.provider(),
            format!("integration://{anchor_id}"),
            checkpoint,
            timestamp,
        )
        .map_err(AnchorProviderError::InvalidAnchor)?;

        AnchorReceipt::new(anchor)
    }

    fn retrieve(
        &self,
        reference: &str,
    ) -> Result<AnchorReceipt, AnchorProviderError> {
        Err(AnchorProviderError::NotFound(reference.to_owned()))
    }
}

fn signed_checkpoint(seed: u8) -> SignedAuditCheckpoint {
    let checkpoint =
        AuditCheckpoint::create(&AuditChain::new()).unwrap();

    let key = SigningKey::from_bytes(&[seed; 32]);

    SignedAuditCheckpoint::sign(checkpoint, &key).unwrap()
}

fn create_receipt(
    provider: &IntegrationProvider,
    checkpoint: &SignedAuditCheckpoint,
    id: &str,
) -> AnchorReceipt {
    provider
        .publish(checkpoint, id, 1_800_000_000_000)
        .unwrap()
}

#[test]
fn verifies_all_layers_successfully() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(81);
    let receipt = create_receipt(&provider, &checkpoint, "verify-001");

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    assert_eq!(report.signature_status(), VerificationStatus::Passed);
    assert_eq!(report.checkpoint_status(), VerificationStatus::Passed);
    assert_eq!(report.provider_status(), VerificationStatus::Passed);
    assert_eq!(report.overall_status(), VerificationStatus::Passed);
    assert!(report.is_valid());
    assert!(report.errors().is_empty());
}

#[test]
fn rejects_receipt_for_another_checkpoint() {
    let provider = IntegrationProvider;
    let first = signed_checkpoint(82);
    let second = signed_checkpoint(83);
    let receipt = create_receipt(&provider, &first, "verify-002");

    let report =
        AnchorVerificationReport::verify(&provider, &second, &receipt);

    assert_eq!(report.signature_status(), VerificationStatus::Passed);
    assert_eq!(report.checkpoint_status(), VerificationStatus::Failed);
    assert_eq!(report.provider_status(), VerificationStatus::Failed);
    assert_eq!(report.overall_status(), VerificationStatus::Failed);
    assert!(!report.is_valid());
}

#[test]
fn rejects_wrong_provider() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(84);

    let anchor = AuditAnchor::create(
        "verify-003",
        AnchorProvider::GitRepository,
        "git:commit-003",
        &checkpoint,
        1_800_000_000_001,
    )
    .unwrap();

    let receipt = AnchorReceipt::new(anchor).unwrap();

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    assert_eq!(report.signature_status(), VerificationStatus::Passed);
    assert_eq!(report.checkpoint_status(), VerificationStatus::Passed);
    assert_eq!(report.provider_status(), VerificationStatus::Failed);
    assert!(!report.is_valid());
}

#[test]
fn report_contains_stable_checkpoint_identity() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(85);
    let receipt = create_receipt(&provider, &checkpoint, "verify-004");

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    assert_eq!(
        report.signer_fingerprint(),
        checkpoint.signer_fingerprint().to_string()
    );

    assert_eq!(
        report.checkpoint_hash(),
        checkpoint.checkpoint().checkpoint_hash()
    );

    assert_eq!(
        report.external_reference(),
        "integration://verify-004"
    );
}

#[test]
fn report_serialization_preserves_all_statuses() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(86);
    let receipt = create_receipt(&provider, &checkpoint, "verify-005");

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    let encoded = serde_json::to_vec(&report).unwrap();

    let restored: AnchorVerificationReport =
        serde_json::from_slice(&encoded).unwrap();

    assert_eq!(restored, report);
    assert!(restored.validate().is_ok());
    assert!(restored.is_valid());
}

#[test]
fn report_validation_rejects_unsupported_version() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(87);
    let receipt = create_receipt(&provider, &checkpoint, "verify-006");

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    let mut value = serde_json::to_value(&report).unwrap();
    value["version"] = serde_json::json!(999);

    let altered: AnchorVerificationReport =
        serde_json::from_value(value).unwrap();

    assert!(altered.validate().is_err());
}

#[test]
fn report_validation_rejects_missing_checkpoint_metadata() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(88);
    let receipt = create_receipt(&provider, &checkpoint, "verify-007");

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    let mut value = serde_json::to_value(&report).unwrap();
    value["checkpoint_hash"] = serde_json::json!("");

    let altered: AnchorVerificationReport =
        serde_json::from_value(value).unwrap();

    assert!(altered.validate().is_err());
}

#[test]
fn failed_provider_verification_is_explained() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(89);

    let anchor = AuditAnchor::create(
        "verify-008",
        AnchorProvider::TimestampAuthority,
        "tsa:receipt-008",
        &checkpoint,
        1_800_000_000_002,
    )
    .unwrap();

    let receipt = AnchorReceipt::new(anchor).unwrap();

    let report =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    assert!(!report.errors().is_empty());
    assert_eq!(report.provider_status(), VerificationStatus::Failed);
    assert!(!report.is_valid());
}

#[test]
fn independent_verification_runs_are_deterministic() {
    let provider = IntegrationProvider;
    let checkpoint = signed_checkpoint(90);
    let receipt = create_receipt(&provider, &checkpoint, "verify-009");

    let first =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    let second =
        AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

    assert_eq!(first, second);
}
