//! Integrity checks and deterministic fingerprints for audit batches.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;
use crate::manifest_audit_batch_serialization::{
    ManifestAuditBatchDocument,
    ManifestAuditBatchSerializationError,
};

/// Current integrity fingerprint format version.
pub const MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION: u32 = 1;

/// Errors produced by batch integrity operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchIntegrityError {
    /// A report could not be serialized.
    Serialization(ManifestAuditBatchSerializationError),
    /// The digest could not be represented as expected.
    InvalidDigest,
}

/// Deterministic integrity metadata for one batch report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAuditBatchFingerprint {
    /// Fingerprint format version.
    pub version: u32,
    /// SHA-256 digest encoded as lowercase hexadecimal.
    pub sha256: String,
    /// Number of bytes covered by the digest.
    pub content_length: usize,
}

/// Computes and verifies batch report fingerprints.
#[derive(Debug, Default)]
pub struct ManifestAuditBatchIntegrity;

impl ManifestAuditBatchIntegrity {
    /// Computes a SHA-256 fingerprint over the canonical document JSON.
    pub fn fingerprint(
        report: &ManifestAuditBatchReport,
    ) -> Result<ManifestAuditBatchFingerprint, ManifestAuditBatchIntegrityError> {
        let document = ManifestAuditBatchDocument::from_report(report);
        let content = document
            .to_json()
            .map_err(ManifestAuditBatchIntegrityError::Serialization)?;

        let digest = sha2::Sha256::digest(content.as_bytes());
        let sha256 = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        Ok(ManifestAuditBatchFingerprint {
            version: MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION,
            sha256,
            content_length: content.len(),
        })
    }

    /// Verifies a report against previously computed fingerprint metadata.
    pub fn verify(
        report: &ManifestAuditBatchReport,
        expected: &ManifestAuditBatchFingerprint,
    ) -> Result<bool, ManifestAuditBatchIntegrityError> {
        if expected.version != MANIFEST_AUDIT_BATCH_INTEGRITY_VERSION {
            return Ok(false);
        }

        if expected.sha256.len() != 64
            || !expected.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ManifestAuditBatchIntegrityError::InvalidDigest);
        }

        let actual = Self::fingerprint(report)?;

        Ok(actual.content_length == expected.content_length
            && actual.sha256 == expected.sha256)
    }
}

use sha2::Digest;
