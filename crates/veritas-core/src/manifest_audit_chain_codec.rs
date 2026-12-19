#![forbid(unsafe_code)]
//! Versioned JSON interchange format for manifest audit chains.

use serde::{Deserialize, Serialize};

use crate::manifest_audit_batch_chain::{
    ManifestAuditBatchChain, ManifestAuditBatchChainEntry,
};

/// Current serialized chain format version.
pub const MANIFEST_AUDIT_CHAIN_CODEC_VERSION: u32 = 1;

/// Serializable representation of one chain entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuditChainEntryDocument {
    /// Zero-based position in the chain.
    pub index: u64,
    /// Digest of the preceding entry, or `None` for the first entry.
    pub previous_digest: Option<String>,
    /// Digest of the audited report.
    pub report_digest: String,
    /// Digest of this chain entry.
    pub chain_digest: String,
}

/// Serializable audit-chain document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAuditChainDocument {
    /// Serialization format version.
    pub format_version: u32,
    /// Ordered chain entries.
    pub entries: Vec<ManifestAuditChainEntryDocument>,
}

/// Errors produced by chain serialization and deserialization.
#[derive(Debug)]
pub enum ManifestAuditChainCodecError {
    /// JSON serialization or deserialization failed.
    Json(serde_json::Error),
    /// The document uses an unsupported format version.
    UnsupportedVersion(u32),
    /// The entries do not form a structurally valid sequence.
    InvalidSequence { index: usize },
}

impl ManifestAuditChainDocument {
    /// Creates a document from an existing audit chain.
    pub fn from_chain(chain: &ManifestAuditBatchChain) -> Self {
        let entries = chain
            .entries()
            .iter()
            .map(|entry| ManifestAuditChainEntryDocument {
                index: entry.index,
                previous_digest: entry.previous_digest.clone(),
                report_digest: entry.report_digest.clone(),
                chain_digest: entry.chain_digest.clone(),
            })
            .collect();

        Self {
            format_version: MANIFEST_AUDIT_CHAIN_CODEC_VERSION,
            entries,
        }
    }

    /// Converts the document entries into chain entry values.
    ///
    /// This checks ordering and predecessor links. Cryptographic chain
    /// verification must still be performed by the chain validator.
    pub fn into_entries(
        self,
    ) -> Result<Vec<ManifestAuditBatchChainEntry>, ManifestAuditChainCodecError> {
        if self.format_version != MANIFEST_AUDIT_CHAIN_CODEC_VERSION {
            return Err(ManifestAuditChainCodecError::UnsupportedVersion(
                self.format_version,
            ));
        }

        for (position, entry) in self.entries.iter().enumerate() {
            let expected_index = position as u64;

            let valid_predecessor = if position == 0 {
                entry.previous_digest.is_none()
            } else {
                entry.previous_digest.as_deref()
                    == Some(self.entries[position - 1].chain_digest.as_str())
            };

            if entry.index != expected_index || !valid_predecessor {
                return Err(ManifestAuditChainCodecError::InvalidSequence {
                    index: position,
                });
            }
        }

        Ok(self
            .entries
            .into_iter()
            .map(|entry| ManifestAuditBatchChainEntry {
                index: entry.index,
                previous_digest: entry.previous_digest,
                report_digest: entry.report_digest,
                chain_digest: entry.chain_digest,
            })
            .collect())
    }

    /// Serializes the document as JSON.
    pub fn to_json(&self) -> Result<String, ManifestAuditChainCodecError> {
        serde_json::to_string_pretty(self)
            .map_err(ManifestAuditChainCodecError::Json)
    }

    /// Deserializes and validates a JSON chain document.
    pub fn from_json(
        input: &str,
    ) -> Result<Self, ManifestAuditChainCodecError> {
        let document: Self = serde_json::from_str(input)
            .map_err(ManifestAuditChainCodecError::Json)?;

        if document.format_version != MANIFEST_AUDIT_CHAIN_CODEC_VERSION {
            return Err(ManifestAuditChainCodecError::UnsupportedVersion(
                document.format_version,
            ));
        }

        // Validate structural ordering and predecessor links.
        let _ = document.clone().into_entries()?;

        Ok(document)
    }
}
