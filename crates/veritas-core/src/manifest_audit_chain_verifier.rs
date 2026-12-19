use crate::manifest_audit_batch::ManifestAuditBatchReport;
use crate::manifest_audit_batch_chain::{
    ManifestAuditBatchChain,
    ManifestAuditBatchChainError,
};
use crate::manifest_audit_batch_integrity::{
    ManifestAuditBatchFingerprint,
    ManifestAuditBatchIntegrity,
    ManifestAuditBatchIntegrityError,
};

/// Errors produced while verifying a chain against audit reports.
#[derive(Debug)]
pub enum ManifestAuditChainVerificationError {
    /// The chain's internal links are invalid.
    InvalidChain(ManifestAuditBatchChainError),
    /// A report fingerprint could not be calculated.
    Fingerprint(ManifestAuditBatchIntegrityError),
    /// The report count differs from the chain entry count.
    EntryCountMismatch {
        /// Number of chain entries.
        chain_entries: usize,
        /// Number of supplied reports.
        reports: usize,
    },
    /// A report does not match its corresponding chain entry.
    ReportMismatch {
        /// Zero-based entry index.
        index: usize,
        /// Expected report fingerprint.
        expected: String,
        /// Actual report fingerprint.
        actual: String,
    },
}

/// Result of verifying a chain against its original reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAuditChainVerificationReport {
    /// Number of verified entries.
    pub verified_entries: usize,
    /// Whether every report matched its chain entry.
    pub valid: bool,
}

/// Verifies the relationship between reports and their hash chain.
pub struct ManifestAuditChainVerifier;

impl ManifestAuditChainVerifier {
    /// Verifies chain structure and report fingerprints in order.
    pub fn verify(
        chain: &ManifestAuditBatchChain,
        reports: &[ManifestAuditBatchReport],
    ) -> Result<ManifestAuditChainVerificationReport,
        ManifestAuditChainVerificationError>
    {
        chain
            .validate()
            .map_err(ManifestAuditChainVerificationError::InvalidChain)?;

        if chain.len() != reports.len() {
            return Err(
                ManifestAuditChainVerificationError::EntryCountMismatch {
                    chain_entries: chain.len(),
                    reports: reports.len(),
                },
            );
        }

        for (index, (entry, report)) in
            chain.entries().iter().zip(reports.iter()).enumerate()
        {
            let actual: ManifestAuditBatchFingerprint =
                ManifestAuditBatchIntegrity::fingerprint(report)
                    .map_err(
                        ManifestAuditChainVerificationError::Fingerprint
                    )?;

            if entry.report_digest != actual.sha256 {
                return Err(
                    ManifestAuditChainVerificationError::ReportMismatch {
                        index,
                        expected: entry.report_digest.clone(),
                        actual: actual.sha256,
                    },
                );
            }
        }

        Ok(ManifestAuditChainVerificationReport {
            verified_entries: reports.len(),
            valid: true,
        })
    }
}
