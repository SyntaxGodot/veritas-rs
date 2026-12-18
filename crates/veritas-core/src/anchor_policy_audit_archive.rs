use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_export::AnchorPolicyAuditExport;

pub const AUDIT_ARCHIVE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditArchiveMetadata {
    archive_id: String,
    created_at_unix_ms: u64,
    producer: String,
    description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditArchive {
    version: u32,
    metadata: AnchorPolicyAuditArchiveMetadata,
    export: AnchorPolicyAuditExport,
    archive_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AnchorPolicyAuditArchiveError {
    #[error("unsupported archive version: {0}")]
    UnsupportedVersion(u32),

    #[error("archive identifier must not be empty")]
    EmptyArchiveId,

    #[error("archive producer must not be empty")]
    EmptyProducer,

    #[error("archive creation timestamp must be greater than zero")]
    InvalidTimestamp,

    #[error("archive description must not be empty when provided")]
    InvalidDescription,

    #[error("archive export is invalid: {0}")]
    InvalidExport(String),

    #[error("archive integrity hash does not match")]
    IntegrityMismatch,

    #[error("archive serialization failed: {0}")]
    Serialization(String),

    #[error("archive deserialization failed: {0}")]
    Deserialization(String),
}

impl AnchorPolicyAuditArchiveMetadata {
    pub fn new(
        archive_id: impl Into<String>,
        created_at_unix_ms: u64,
        producer: impl Into<String>,
        description: Option<String>,
    ) -> Self {
        Self {
            archive_id: archive_id.into(),
            created_at_unix_ms,
            producer: producer.into(),
            description,
        }
    }

    pub fn archive_id(&self) -> &str {
        &self.archive_id
    }

    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }

    pub fn producer(&self) -> &str {
        &self.producer
    }

    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    fn validate(&self) -> Result<(), AnchorPolicyAuditArchiveError> {
        if self.archive_id.trim().is_empty() {
            return Err(AnchorPolicyAuditArchiveError::EmptyArchiveId);
        }

        if self.producer.trim().is_empty() {
            return Err(AnchorPolicyAuditArchiveError::EmptyProducer);
        }

        if self.created_at_unix_ms == 0 {
            return Err(AnchorPolicyAuditArchiveError::InvalidTimestamp);
        }

        if self.description.as_ref().is_some_and(|value| value.trim().is_empty()) {
            return Err(AnchorPolicyAuditArchiveError::InvalidDescription);
        }

        Ok(())
    }
}

impl AnchorPolicyAuditArchive {
    pub fn create(
        metadata: AnchorPolicyAuditArchiveMetadata,
        export: AnchorPolicyAuditExport,
    ) -> Result<Self, AnchorPolicyAuditArchiveError> {
        metadata.validate()?;

        export.validate().map_err(|error| {
            AnchorPolicyAuditArchiveError::InvalidExport(error.to_string())
        })?;

        let archive = Self {
            version: AUDIT_ARCHIVE_VERSION,
            metadata,
            export,
            archive_hash: String::new(),
        };

        let archive_hash = archive.calculate_hash()?;

        let archive = Self {
            archive_hash,
            ..archive
        };

        archive.validate()?;

        Ok(archive)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn metadata(&self) -> &AnchorPolicyAuditArchiveMetadata {
        &self.metadata
    }

    pub fn export(&self) -> &AnchorPolicyAuditExport {
        &self.export
    }

    pub fn archive_hash(&self) -> &str {
        &self.archive_hash
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyAuditArchiveError> {
        if self.version != AUDIT_ARCHIVE_VERSION {
            return Err(
                AnchorPolicyAuditArchiveError::UnsupportedVersion(self.version),
            );
        }

        self.metadata.validate()?;

        self.export.validate().map_err(|error| {
            AnchorPolicyAuditArchiveError::InvalidExport(error.to_string())
        })?;

        let expected_hash = self.calculate_hash()?;

        if self.archive_hash != expected_hash {
            return Err(AnchorPolicyAuditArchiveError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(&self) -> Result<String, AnchorPolicyAuditArchiveError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            AnchorPolicyAuditArchiveError::Serialization(error.to_string())
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, AnchorPolicyAuditArchiveError> {
        let archive: Self = serde_json::from_str(json).map_err(|error| {
            AnchorPolicyAuditArchiveError::Deserialization(error.to_string())
        })?;

        archive.validate()?;

        Ok(archive)
    }

    fn calculate_hash(&self) -> Result<String, AnchorPolicyAuditArchiveError> {
        let payload = serde_json::to_vec(&(
            self.version,
            &self.metadata,
            &self.export,
        ))
        .map_err(|error| {
            AnchorPolicyAuditArchiveError::Serialization(error.to_string())
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }
}
