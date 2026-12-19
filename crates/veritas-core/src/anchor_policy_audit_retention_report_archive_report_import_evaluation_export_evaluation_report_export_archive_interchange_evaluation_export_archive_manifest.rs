#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Integrity manifests for evaluation export archives.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    EvaluationExportArchiveError,
    RetentionArchiveInterchangeEvaluationExportArchive,
};

/// Current evaluation export manifest version.
pub const EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION: u32 = 1;

/// SHA-256 digest encoded as lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveContentDigest {
    algorithm: String,
    value: String,
}

impl ArchiveContentDigest {
    /// Computes a SHA-256 digest over the supplied bytes.
    pub fn sha256(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);

        Self {
            algorithm: "SHA-256".to_owned(),
            value: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
        }
    }

    /// Returns the digest algorithm.
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Returns the hexadecimal digest value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Validates the digest representation.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveManifestError> {
        if self.algorithm != "SHA-256" {
            return Err(EvaluationExportArchiveManifestError::UnsupportedDigestAlgorithm(
                self.algorithm.clone(),
            ));
        }

        if self.value.len() != 64
            || !self.value.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(EvaluationExportArchiveManifestError::InvalidDigest);
        }

        Ok(())
    }
}

/// Manifest describing an archived evaluation export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationExportArchiveManifest {
    version: u32,
    archive_id: String,
    archive_version: u32,
    created_at_unix_ms: u64,
    content_length: u64,
    content_digest: ArchiveContentDigest,
}

impl EvaluationExportArchiveManifest {
    /// Creates a manifest from serialized archive content.
    pub fn create(
        archive: &RetentionArchiveInterchangeEvaluationExportArchive,
    ) -> Result<Self, EvaluationExportArchiveManifestError> {
        archive.validate()?;

        let content = archive.to_json()?;
        let bytes = content.as_bytes();

        let manifest = Self {
            version: EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION,
            archive_id: archive.archive_id().to_owned(),
            archive_version: archive.version(),
            created_at_unix_ms: archive.archived_at_unix_ms(),
            content_length: u64::try_from(bytes.len())
                .map_err(|_| EvaluationExportArchiveManifestError::LengthOverflow)?,
            content_digest: ArchiveContentDigest::sha256(bytes),
        };

        manifest.validate()?;
        Ok(manifest)
    }

    /// Returns the manifest version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the archive identifier.
    pub fn archive_id(&self) -> &str {
        &self.archive_id
    }

    /// Returns the archived format version.
    pub fn archive_version(&self) -> u32 {
        self.archive_version
    }

    /// Returns the creation timestamp.
    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }

    /// Returns the serialized content length.
    pub fn content_length(&self) -> u64 {
        self.content_length
    }

    /// Returns the content digest.
    pub fn content_digest(&self) -> &ArchiveContentDigest {
        &self.content_digest
    }

    /// Verifies serialized content against this manifest.
    pub fn verify_content(
        &self,
        content: &[u8],
    ) -> Result<(), EvaluationExportArchiveManifestError> {
        self.validate()?;

        let actual_length = u64::try_from(content.len())
            .map_err(|_| EvaluationExportArchiveManifestError::LengthOverflow)?;

        if actual_length != self.content_length {
            return Err(EvaluationExportArchiveManifestError::LengthMismatch {
                expected: self.content_length,
                actual: actual_length,
            });
        }

        let actual_digest = ArchiveContentDigest::sha256(content);

        if actual_digest != self.content_digest {
            return Err(EvaluationExportArchiveManifestError::DigestMismatch);
        }

        let archive = RetentionArchiveInterchangeEvaluationExportArchive::from_json(
            std::str::from_utf8(content)
                .map_err(|_| EvaluationExportArchiveManifestError::InvalidUtf8)?,
        )?;

        if archive.archive_id() != self.archive_id
            || archive.version() != self.archive_version
        {
            return Err(EvaluationExportArchiveManifestError::ArchiveMetadataMismatch);
        }

        Ok(())
    }

    /// Validates manifest metadata.
    pub fn validate(
        &self,
    ) -> Result<(), EvaluationExportArchiveManifestError> {
        if self.version != EVALUATION_EXPORT_ARCHIVE_MANIFEST_VERSION {
            return Err(EvaluationExportArchiveManifestError::UnsupportedManifestVersion(
                self.version,
            ));
        }

        if self.archive_id.trim().is_empty() {
            return Err(EvaluationExportArchiveManifestError::EmptyArchiveId);
        }

        if self.archive_version == 0 {
            return Err(EvaluationExportArchiveManifestError::InvalidArchiveVersion);
        }

        self.content_digest.validate()
    }

    /// Serializes the manifest as JSON.
    pub fn to_json(&self) -> Result<String, EvaluationExportArchiveManifestError> {
        self.validate()?;

        serde_json::to_string(self)
            .map_err(|error| EvaluationExportArchiveManifestError::Serialization(
                error.to_string(),
            ))
    }

    /// Deserializes and validates a manifest from JSON.
    pub fn from_json(
        json: &str,
    ) -> Result<Self, EvaluationExportArchiveManifestError> {
        let manifest: Self = serde_json::from_str(json)
            .map_err(|error| EvaluationExportArchiveManifestError::Serialization(
                error.to_string(),
            ))?;

        manifest.validate()?;
        Ok(manifest)
    }
}

/// Errors raised by archive manifest operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveManifestError {
    /// The archive identifier is empty.
    EmptyArchiveId,
    /// The archive format version is invalid.
    InvalidArchiveVersion,
    /// The manifest version is unsupported.
    UnsupportedManifestVersion(u32),
    /// The digest algorithm is unsupported.
    UnsupportedDigestAlgorithm(String),
    /// The digest has an invalid representation.
    InvalidDigest,
    /// Serialized content length does not match.
    LengthMismatch {
        /// Expected byte length.
        expected: u64,
        /// Actual byte length.
        actual: u64,
    },
    /// Content digest does not match.
    DigestMismatch,
    /// Archive metadata differs from the manifest.
    ArchiveMetadataMismatch,
    /// Content is not valid UTF-8.
    InvalidUtf8,
    /// Content length cannot be represented.
    LengthOverflow,
    /// JSON serialization or deserialization failed.
    Serialization(String),
    /// The underlying archive failed validation.
    InvalidArchive(EvaluationExportArchiveError),
}

impl From<EvaluationExportArchiveError> for EvaluationExportArchiveManifestError {
    fn from(error: EvaluationExportArchiveError) -> Self {
        Self::InvalidArchive(error)
    }
}

impl fmt::Display for EvaluationExportArchiveManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvaluationExportArchiveManifestError {}
