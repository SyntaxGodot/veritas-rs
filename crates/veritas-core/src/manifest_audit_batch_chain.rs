//! Hash-linked chain of manifest audit batch records.

#![forbid(unsafe_code)]

use crate::manifest_audit_batch::ManifestAuditBatchReport;
use crate::manifest_audit_batch_integrity::{
    ManifestAuditBatchIntegrity,
    ManifestAuditBatchIntegrityError,
};

use sha2::{Digest, Sha256};

/// Current audit-chain format version.
pub const MANIFEST_AUDIT_BATCH_CHAIN_VERSION: u32 = 1;

/// A single hash-linked audit-chain entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAuditBatchChainEntry {
    /// Zero-based position in the chain.
    pub index: usize,
    /// Fingerprint of the preceding entry, absent for the first entry.
    pub previous_digest: Option<String>,
    /// Fingerprint of the current batch report.
    pub report_digest: String,
    /// Digest covering this entry and its predecessor.
    pub chain_digest: String,
}

/// Errors produced by audit-chain operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAuditBatchChainError {
    /// A report fingerprint could not be computed.
    Fingerprint(ManifestAuditBatchIntegrityError),
    /// The supplied chain does not satisfy its hash-link invariants.
    InvalidChain {
        /// Index of the first invalid entry.
        index: usize,
    },
}

/// Append-only hash-linked audit-chain builder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestAuditBatchChain {
    entries: Vec<ManifestAuditBatchChainEntry>,
}

impl ManifestAuditBatchChain {
    /// Creates an empty audit chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a report and returns the resulting chain entry.
    pub fn append(
        &mut self,
        report: &ManifestAuditBatchReport,
    ) -> Result<&ManifestAuditBatchChainEntry, ManifestAuditBatchChainError> {
        let fingerprint = ManifestAuditBatchIntegrity::fingerprint(report)
            .map_err(ManifestAuditBatchChainError::Fingerprint)?;

        let index = self.entries.len();
        let previous_digest = self
            .entries
            .last()
            .map(|entry| entry.chain_digest.clone());

        let chain_digest = Self::calculate_digest(
            index,
            previous_digest.as_deref(),
            &fingerprint.sha256,
        );

        self.entries.push(ManifestAuditBatchChainEntry {
            index,
            previous_digest,
            report_digest: fingerprint.sha256,
            chain_digest,
        });

        Ok(self.entries.last().expect("entry was just appended"))
    }

    /// Returns all entries in insertion order.
    pub fn entries(&self) -> &[ManifestAuditBatchChainEntry] {
        &self.entries
    }

    /// Returns the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the chain contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verifies indexes, links, and entry digests.
    pub fn validate(&self) -> Result<(), ManifestAuditBatchChainError> {
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_previous = index
                .checked_sub(1)
                .map(|previous| self.entries[previous].chain_digest.clone());

            if entry.index != index
                || entry.previous_digest != expected_previous
                || entry.report_digest.len() != 64
                || !entry.report_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(ManifestAuditBatchChainError::InvalidChain { index });
            }

            let expected_digest = Self::calculate_digest(
                index,
                entry.previous_digest.as_deref(),
                &entry.report_digest,
            );

            if entry.chain_digest != expected_digest {
                return Err(ManifestAuditBatchChainError::InvalidChain { index });
            }
        }

        Ok(())
    }

    fn calculate_digest(
        index: usize,
        previous_digest: Option<&str>,
        report_digest: &str,
    ) -> String {
        let mut hasher = Sha256::new();

        hasher.update(MANIFEST_AUDIT_BATCH_CHAIN_VERSION.to_be_bytes());
        hasher.update((index as u64).to_be_bytes());

        match previous_digest {
            Some(digest) => {
                hasher.update([1]);
                hasher.update(digest.as_bytes());
            }
            None => hasher.update([0]),
        }

        hasher.update(report_digest.as_bytes());

        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

impl ManifestAuditBatchChain {
    /// Reconstructs a chain from imported entries.
    ///
    /// Call `validate()` after construction to verify its links and digests.
    pub fn from_entries(entries: Vec<ManifestAuditBatchChainEntry>) -> Self {
        Self { entries }
    }
}
