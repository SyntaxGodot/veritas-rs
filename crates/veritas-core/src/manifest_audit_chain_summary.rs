use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::manifest_audit_chain_verifier::{
    ManifestAuditChainVerificationReport,
};

/// Schema version for chain verification summaries.
pub const MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION: u32 = 1;

/// A compact record of an audit-chain verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuditChainSummary {
    /// Summary schema version.
    pub version: u32,
    /// Number of entries verified.
    pub verified_entries: usize,
    /// Whether verification succeeded.
    pub valid: bool,
    /// SHA-256 digest of the summary's canonical fields.
    pub digest: String,
}

/// Errors produced while creating or checking a summary.
#[derive(Debug)]
pub enum ManifestAuditChainSummaryError {
    /// The supplied summary uses an unsupported version.
    UnsupportedVersion(u32),
    /// The supplied digest does not match its contents.
    DigestMismatch,
}

/// Creates and verifies audit-chain summaries.
pub struct ManifestAuditChainSummaryBuilder;

impl ManifestAuditChainSummaryBuilder {
    /// Builds a summary from a verification report.
    pub fn build(
        report: &ManifestAuditChainVerificationReport,
    ) -> ManifestAuditChainSummary {
        let mut summary = ManifestAuditChainSummary {
            version: MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION,
            verified_entries: report.verified_entries,
            valid: report.valid,
            digest: String::new(),
        };

        summary.digest = Self::calculate_digest(&summary);
        summary
    }

    /// Verifies the summary version and digest.
    pub fn verify(
        summary: &ManifestAuditChainSummary,
    ) -> Result<(), ManifestAuditChainSummaryError> {
        if summary.version != MANIFEST_AUDIT_CHAIN_SUMMARY_VERSION {
            return Err(
                ManifestAuditChainSummaryError::UnsupportedVersion(
                    summary.version,
                ),
            );
        }

        if summary.digest != Self::calculate_digest(summary) {
            return Err(ManifestAuditChainSummaryError::DigestMismatch);
        }

        Ok(())
    }

    fn calculate_digest(summary: &ManifestAuditChainSummary) -> String {
        let canonical = format!(
            "{}:{}:{}",
            summary.version,
            summary.verified_entries,
            summary.valid
        );

        let digest = Sha256::digest(canonical.as_bytes());

        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
