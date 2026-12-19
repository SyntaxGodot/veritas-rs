use crate::manifest_audit_chain_summary::{
    ManifestAuditChainSummary,
    ManifestAuditChainSummaryBuilder,
    ManifestAuditChainSummaryError,
};

/// Errors produced by summary JSON encoding and decoding.
#[derive(Debug)]
pub enum ManifestAuditChainSummaryCodecError {
    /// JSON serialization or deserialization failed.
    Json(serde_json::Error),
    /// The summary failed integrity validation.
    InvalidSummary(ManifestAuditChainSummaryError),
}

/// JSON codec for audit-chain verification summaries.
pub struct ManifestAuditChainSummaryCodec;

impl ManifestAuditChainSummaryCodec {
    /// Serializes a summary after validating its digest.
    pub fn encode(
        summary: &ManifestAuditChainSummary,
    ) -> Result<String, ManifestAuditChainSummaryCodecError> {
        ManifestAuditChainSummaryBuilder::verify(summary)
            .map_err(ManifestAuditChainSummaryCodecError::InvalidSummary)?;

        serde_json::to_string(summary)
            .map_err(ManifestAuditChainSummaryCodecError::Json)
    }

    /// Deserializes and validates a summary.
    pub fn decode(
        input: &str,
    ) -> Result<ManifestAuditChainSummary, ManifestAuditChainSummaryCodecError>
    {
        let summary: ManifestAuditChainSummary =
            serde_json::from_str(input)
                .map_err(ManifestAuditChainSummaryCodecError::Json)?;

        ManifestAuditChainSummaryBuilder::verify(&summary)
            .map_err(ManifestAuditChainSummaryCodecError::InvalidSummary)?;

        Ok(summary)
    }
}
