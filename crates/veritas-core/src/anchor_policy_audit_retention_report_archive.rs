use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_export::{
    AnchorPolicyAuditRetentionReportExport,
    RetentionReportExportError,
};

const ARCHIVE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionReportArchiveMetadata {
    archive_id: String,
    created_at_unix_ms: u64,
    producer: String,
    description: String,
}

impl RetentionReportArchiveMetadata {
    pub fn new(
        archive_id: impl Into<String>,
        created_at_unix_ms: u64,
        producer: impl Into<String>,
        description: impl Into<String>,
    ) -> Result<Self, RetentionReportArchiveError> {
        let metadata = Self {
            archive_id: archive_id.into(),
            created_at_unix_ms,
            producer: producer.into(),
            description: description.into(),
        };

        metadata.validate()?;
        Ok(metadata)
    }

    pub fn validate(&self) -> Result<(), RetentionReportArchiveError> {
        if self.archive_id.trim().is_empty()
            || self.producer.trim().is_empty()
        {
            return Err(RetentionReportArchiveError::InvalidMetadata);
        }

        if self.created_at_unix_ms == 0 {
            return Err(RetentionReportArchiveError::InvalidTimestamp);
        }

        Ok(())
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

    pub fn description(&self) -> &str {
        &self.description
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionReportArchive {
    version: u32,
    metadata: RetentionReportArchiveMetadata,
    export: AnchorPolicyAuditRetentionReportExport,
    archive_hash: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionReportArchiveError {
    #[error("invalid archive metadata")]
    InvalidMetadata,

    #[error("invalid archive timestamp")]
    InvalidTimestamp,

    #[error("invalid archive identifier")]
    InvalidArchiveId,

    #[error("source export validation failed: {0}")]
    InvalidExport(String),

    #[error("archive integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization error: {0}")]
    Serialization(String),
}

impl AnchorPolicyAuditRetentionReportArchive {
    pub fn create(
        metadata: RetentionReportArchiveMetadata,
        export: AnchorPolicyAuditRetentionReportExport,
    ) -> Result<Self, RetentionReportArchiveError> {
        metadata.validate()?;

        export
            .validate()
            .map_err(|error: RetentionReportExportError| {
                RetentionReportArchiveError::InvalidExport(error.to_string())
            })?;

        let archive_hash = Self::calculate_hash(
            ARCHIVE_VERSION,
            &metadata,
            &export,
        )?;

        let archive = Self {
            version: ARCHIVE_VERSION,
            metadata,
            export,
            archive_hash,
        };

        archive.validate()?;
        Ok(archive)
    }

    fn calculate_hash(
        version: u32,
        metadata: &RetentionReportArchiveMetadata,
        export: &AnchorPolicyAuditRetentionReportExport,
    ) -> Result<String, RetentionReportArchiveError> {
        let payload = serde_json::to_vec(&(version, metadata, export))
            .map_err(|error| {
                RetentionReportArchiveError::Serialization(error.to_string())
            })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(&self) -> Result<(), RetentionReportArchiveError> {
        if self.version != ARCHIVE_VERSION {
            return Err(RetentionReportArchiveError::IntegrityMismatch);
        }

        self.metadata.validate()?;

        self.export
            .validate()
            .map_err(|error| {
                RetentionReportArchiveError::InvalidExport(error.to_string())
            })?;

        if self.archive_hash.len() != 64 {
            return Err(RetentionReportArchiveError::IntegrityMismatch);
        }

        let expected_hash = Self::calculate_hash(
            self.version,
            &self.metadata,
            &self.export,
        )?;

        if expected_hash != self.archive_hash {
            return Err(RetentionReportArchiveError::IntegrityMismatch);
        }

        Ok(())
    }

    pub fn to_json(&self) -> Result<String, RetentionReportArchiveError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionReportArchiveError::Serialization(error.to_string())
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionReportArchiveError> {
        let archive: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionReportArchiveError::Serialization(error.to_string())
            })?;

        archive.validate()?;
        Ok(archive)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn metadata(&self) -> &RetentionReportArchiveMetadata {
        &self.metadata
    }

    pub fn export(&self) -> &AnchorPolicyAuditRetentionReportExport {
        &self.export
    }

    pub fn archive_hash(&self) -> &str {
        &self.archive_hash
    }
}
