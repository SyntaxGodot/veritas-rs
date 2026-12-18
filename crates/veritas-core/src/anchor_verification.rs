use serde::{Deserialize, Serialize};

use crate::anchor_provider::{
    AnchorProviderError,
    AnchorReceipt,
    AuditAnchorProvider,
};
use crate::signed_audit_checkpoint::SignedAuditCheckpoint;

pub const ANCHOR_VERIFICATION_REPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationStatus {
    Passed,
    Failed,
    NotPerformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorVerificationReport {
    version: u32,
    signature_status: VerificationStatus,
    checkpoint_status: VerificationStatus,
    provider_status: VerificationStatus,
    overall_status: VerificationStatus,
    signer_fingerprint: String,
    checkpoint_hash: String,
    external_reference: String,
    errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorVerificationError {
    InvalidReportVersion(u32),
    VerificationFailed(String),
    MissingCheckpointMetadata,
    MissingExternalReference,
}

impl std::fmt::Display for AnchorVerificationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidReportVersion(version) => {
                write!(formatter, "unsupported verification report version: {version}")
            }
            Self::VerificationFailed(message) => {
                write!(formatter, "anchor verification failed: {message}")
            }
            Self::MissingCheckpointMetadata => {
                write!(formatter, "checkpoint metadata is missing")
            }
            Self::MissingExternalReference => {
                write!(formatter, "external reference is missing")
            }
        }
    }
}

impl std::error::Error for AnchorVerificationError {}

impl AnchorVerificationReport {
    pub fn verify<P: AuditAnchorProvider>(
        provider: &P,
        checkpoint: &SignedAuditCheckpoint,
        receipt: &AnchorReceipt,
    ) -> Self {
        let mut report = Self {
            version: ANCHOR_VERIFICATION_REPORT_VERSION,
            signature_status: VerificationStatus::NotPerformed,
            checkpoint_status: VerificationStatus::NotPerformed,
            provider_status: VerificationStatus::NotPerformed,
            overall_status: VerificationStatus::NotPerformed,
            signer_fingerprint: checkpoint
                .signer_fingerprint()
                .to_string(),
            checkpoint_hash: checkpoint
                .checkpoint()
                .checkpoint_hash()
                .to_owned(),
            external_reference: receipt
                .anchor()
                .external_reference()
                .to_owned(),
            errors: Vec::new(),
        };

        match checkpoint.verify() {
            Ok(()) => {
                report.signature_status = VerificationStatus::Passed;
                report.checkpoint_status = VerificationStatus::Passed;
            }
            Err(error) => {
                report.signature_status = VerificationStatus::Failed;
                report.checkpoint_status = VerificationStatus::Failed;
                report.errors.push(format!(
                    "signed checkpoint verification: {error}"
                ));
            }
        }

        if report.signature_status == VerificationStatus::Passed {
            match receipt.anchor().matches_checkpoint(checkpoint) {
                Ok(true) => {
                    report.checkpoint_status = VerificationStatus::Passed;
                }
                Ok(false) => {
                    report.checkpoint_status = VerificationStatus::Failed;
                    report.errors.push(
                        "anchor does not match the supplied checkpoint".to_owned(),
                    );
                }
                Err(error) => {
                    report.checkpoint_status = VerificationStatus::Failed;
                    report.errors.push(format!(
                        "anchor checkpoint comparison: {error}"
                    ));
                }
            }

            match provider.verify(checkpoint, receipt) {
                Ok(()) => {
                    report.provider_status = VerificationStatus::Passed;
                }
                Err(error) => {
                    report.provider_status = VerificationStatus::Failed;
                    report.errors.push(format!(
                        "provider verification: {error}"
                    ));
                }
            }
        } else {
            report.provider_status = VerificationStatus::NotPerformed;
        }

        report.overall_status = if report.signature_status == VerificationStatus::Passed
            && report.checkpoint_status == VerificationStatus::Passed
            && report.provider_status == VerificationStatus::Passed
        {
            VerificationStatus::Passed
        } else {
            VerificationStatus::Failed
        };

        report
    }

    pub fn validate(&self) -> Result<(), AnchorVerificationError> {
        if self.version != ANCHOR_VERIFICATION_REPORT_VERSION {
            return Err(
                AnchorVerificationError::InvalidReportVersion(self.version)
            );
        }

        if self.signer_fingerprint.trim().is_empty()
            || self.checkpoint_hash.trim().is_empty()
        {
            return Err(AnchorVerificationError::MissingCheckpointMetadata);
        }

        if self.external_reference.trim().is_empty() {
            return Err(AnchorVerificationError::MissingExternalReference);
        }

        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.overall_status == VerificationStatus::Passed
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn signature_status(&self) -> VerificationStatus {
        self.signature_status
    }

    pub fn checkpoint_status(&self) -> VerificationStatus {
        self.checkpoint_status
    }

    pub fn provider_status(&self) -> VerificationStatus {
        self.provider_status
    }

    pub fn overall_status(&self) -> VerificationStatus {
        self.overall_status
    }

    pub fn signer_fingerprint(&self) -> &str {
        &self.signer_fingerprint
    }

    pub fn checkpoint_hash(&self) -> &str {
        &self.checkpoint_hash
    }

    pub fn external_reference(&self) -> &str {
        &self.external_reference
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }
}

impl From<AnchorProviderError> for AnchorVerificationError {
    fn from(error: AnchorProviderError) -> Self {
        Self::VerificationFailed(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_anchor::AnchorProvider;
    use crate::audit_chain::AuditChain;
    use crate::audit_checkpoint::AuditCheckpoint;
    use crate::anchor_provider::{
        AnchorProviderError,
        AnchorReceipt,
    };
    use ed25519_dalek::SigningKey;

    struct TestProvider;

    impl AuditAnchorProvider for TestProvider {
        fn provider(&self) -> AnchorProvider {
            AnchorProvider::Custom("verification-test".to_owned())
        }

        fn publish(
            &self,
            checkpoint: &SignedAuditCheckpoint,
            anchor_id: &str,
            timestamp: u64,
        ) -> Result<AnchorReceipt, AnchorProviderError> {
            let anchor = crate::audit_anchor::AuditAnchor::create(
                anchor_id,
                self.provider(),
                format!("test://{anchor_id}"),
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

    fn signed_checkpoint() -> SignedAuditCheckpoint {
        let checkpoint =
            AuditCheckpoint::create(&AuditChain::new()).unwrap();
        let key = SigningKey::from_bytes(&[71; 32]);

        SignedAuditCheckpoint::sign(checkpoint, &key).unwrap()
    }

    #[test]
    fn successful_verification_has_all_passed_statuses() {
        let provider = TestProvider;
        let checkpoint = signed_checkpoint();

        let receipt = provider
            .publish(&checkpoint, "report-001", 1_800_000_000_000)
            .unwrap();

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
    fn report_contains_checkpoint_metadata() {
        let provider = TestProvider;
        let checkpoint = signed_checkpoint();

        let receipt = provider
            .publish(&checkpoint, "report-002", 1_800_000_000_001)
            .unwrap();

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
    }

    #[test]
    fn report_survives_serialization_round_trip() {
        let provider = TestProvider;
        let checkpoint = signed_checkpoint();

        let receipt = provider
            .publish(&checkpoint, "report-003", 1_800_000_000_002)
            .unwrap();

        let report =
            AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

        let encoded = serde_json::to_vec(&report).unwrap();

        let decoded: AnchorVerificationReport =
            serde_json::from_slice(&encoded).unwrap();

        assert_eq!(decoded, report);
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn rejects_wrong_provider() {
        let provider = TestProvider;
        let checkpoint = signed_checkpoint();

        let anchor = crate::audit_anchor::AuditAnchor::create(
            "report-004",
            AnchorProvider::GitRepository,
            "git:commit-004",
            &checkpoint,
            1_800_000_000_003,
        )
        .unwrap();

        let receipt = AnchorReceipt::new(anchor).unwrap();

        let report =
            AnchorVerificationReport::verify(&provider, &checkpoint, &receipt);

        assert_eq!(report.provider_status(), VerificationStatus::Failed);
        assert!(!report.is_valid());
        assert!(!report.errors().is_empty());
    }
}
