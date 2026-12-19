#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Serializable archives for archive-interchange evaluation export reports.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Current archive format version.
pub const RETENTION_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_ARCHIVE_VERSION: u32 = 1;

/// A serializable snapshot of one evaluated registry store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivedEvaluationExportStore {
    registry_name: String,
    revision: u64,
    export_count: usize,
    valid: bool,
    error: Option<String>,
}

impl ArchivedEvaluationExportStore {
    /// Creates a validated archived store evaluation.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        export_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, EvaluationExportArchiveError> {
        let registry_name = registry_name.into();

        if registry_name.trim().is_empty() {
            return Err(EvaluationExportArchiveError::EmptyRegistryName);
        }

        if revision == 0 {
            return Err(EvaluationExportArchiveError::InvalidRevision);
        }

        if valid && error.is_some() {
            return Err(EvaluationExportArchiveError::InconsistentEvaluation);
        }

        if !valid && error.is_none() {
            return Err(EvaluationExportArchiveError::MissingEvaluationError);
        }

        Ok(Self {
            registry_name,
            revision,
            export_count,
            valid,
            error,
        })
    }

    /// Returns the registry entry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the registry entry revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of exports.
    pub fn export_count(&self) -> usize {
        self.export_count
    }

    /// Returns whether the store evaluation was valid.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the evaluation error, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates the archived store evaluation.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveError> {
        if self.registry_name.trim().is_empty() {
            return Err(EvaluationExportArchiveError::EmptyRegistryName);
        }

        if self.revision == 0 {
            return Err(EvaluationExportArchiveError::InvalidRevision);
        }

        if self.valid && self.error.is_some() {
            return Err(EvaluationExportArchiveError::InconsistentEvaluation);
        }

        if !self.valid && self.error.is_none() {
            return Err(EvaluationExportArchiveError::MissingEvaluationError);
        }

        Ok(())
    }
}

/// Immutable snapshot of an evaluation export registry report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationExportRegistrySnapshot {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_exports: usize,
    store_evaluations: Vec<ArchivedEvaluationExportStore>,
}

impl EvaluationExportRegistrySnapshot {
    /// Returns the source report version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the source evaluation timestamp.
    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    /// Returns the total number of stores.
    pub fn total_stores(&self) -> usize {
        self.total_stores
    }

    /// Returns the number of valid stores.
    pub fn valid_stores(&self) -> usize {
        self.valid_stores
    }

    /// Returns the number of invalid stores.
    pub fn invalid_stores(&self) -> usize {
        self.invalid_stores
    }

    /// Returns the total number of exports.
    pub fn total_exports(&self) -> usize {
        self.total_exports
    }

    /// Returns archived store evaluations.
    pub fn store_evaluations(&self) -> &[ArchivedEvaluationExportStore] {
        &self.store_evaluations
    }

    /// Validates snapshot consistency.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveError> {
        if self.version == 0 {
            return Err(EvaluationExportArchiveError::UnsupportedSourceVersion(
                self.version,
            ));
        }

        if self.total_stores != self.store_evaluations.len()
            || self.valid_stores + self.invalid_stores != self.total_stores
        {
            return Err(EvaluationExportArchiveError::InconsistentSnapshot);
        }

        let mut valid_count = 0usize;
        let mut invalid_count = 0usize;
        let mut export_count = 0usize;

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid_count += 1;
            } else {
                invalid_count += 1;
            }

            export_count = export_count
                .checked_add(evaluation.export_count())
                .ok_or(EvaluationExportArchiveError::CountOverflow)?;
        }

        if valid_count != self.valid_stores
            || invalid_count != self.invalid_stores
            || export_count != self.total_exports
        {
            return Err(EvaluationExportArchiveError::InconsistentSnapshot);
        }

        Ok(())
    }
}

/// A versioned archive containing an evaluation export registry snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveInterchangeEvaluationExportArchive {
    version: u32,
    archive_id: String,
    archived_at_unix_ms: u64,
    snapshot: EvaluationExportRegistrySnapshot,
}

impl RetentionArchiveInterchangeEvaluationExportArchive {
    /// Creates an archive from an evaluation registry report.
    pub fn create(
        archive_id: impl Into<String>,
        archived_at_unix_ms: u64,
        report: &veritas_core_placeholder::Report,
    ) -> Result<Self, EvaluationExportArchiveError> {
        let _ = (archive_id, archived_at_unix_ms, report);
        Err(EvaluationExportArchiveError::SourceReportConversionUnavailable)
    }

    /// Creates an archive from an already validated snapshot.
    pub fn from_snapshot(
        archive_id: impl Into<String>,
        archived_at_unix_ms: u64,
        snapshot: EvaluationExportRegistrySnapshot,
    ) -> Result<Self, EvaluationExportArchiveError> {
        let archive_id = archive_id.into();

        if archive_id.trim().is_empty() {
            return Err(EvaluationExportArchiveError::EmptyArchiveId);
        }

        snapshot.validate()?;

        let archive = Self {
            version: RETENTION_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_ARCHIVE_VERSION,
            archive_id,
            archived_at_unix_ms,
            snapshot,
        };

        archive.validate()?;
        Ok(archive)
    }

    /// Returns the archive format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the archive identifier.
    pub fn archive_id(&self) -> &str {
        &self.archive_id
    }

    /// Returns the archive timestamp.
    pub fn archived_at_unix_ms(&self) -> u64 {
        self.archived_at_unix_ms
    }

    /// Returns the archived evaluation snapshot.
    pub fn snapshot(&self) -> &EvaluationExportRegistrySnapshot {
        &self.snapshot
    }

    /// Validates archive metadata and its snapshot.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveError> {
        if self.version != RETENTION_ARCHIVE_INTERCHANGE_EVALUATION_EXPORT_ARCHIVE_VERSION {
            return Err(EvaluationExportArchiveError::UnsupportedArchiveVersion(
                self.version,
            ));
        }

        if self.archive_id.trim().is_empty() {
            return Err(EvaluationExportArchiveError::EmptyArchiveId);
        }

        self.snapshot.validate()
    }

    /// Serializes the archive as compact JSON.
    pub fn to_json(&self) -> Result<String, EvaluationExportArchiveError> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|error| EvaluationExportArchiveError::Serialization(error.to_string()))
    }

    /// Serializes the archive as formatted JSON.
    pub fn to_pretty_json(&self) -> Result<String, EvaluationExportArchiveError> {
        self.validate()?;
        serde_json::to_string_pretty(self)
            .map_err(|error| EvaluationExportArchiveError::Serialization(error.to_string()))
    }

    /// Deserializes and validates an archive from JSON.
    pub fn from_json(json: &str) -> Result<Self, EvaluationExportArchiveError> {
        let archive: Self = serde_json::from_str(json)
            .map_err(|error| EvaluationExportArchiveError::Serialization(error.to_string()))?;

        archive.validate()?;
        Ok(archive)
    }
}

/// Errors raised by evaluation export archive operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveError {
    /// The archive identifier is empty.
    EmptyArchiveId,
    /// A registry name is empty.
    EmptyRegistryName,
    /// A registry revision is invalid.
    InvalidRevision,
    /// A valid evaluation unexpectedly contains an error.
    InconsistentEvaluation,
    /// An invalid evaluation has no explanatory error.
    MissingEvaluationError,
    /// The archive format version is unsupported.
    UnsupportedArchiveVersion(u32),
    /// The source report version is unsupported.
    UnsupportedSourceVersion(u32),
    /// Snapshot totals do not match their entries.
    InconsistentSnapshot,
    /// An aggregate count overflowed.
    CountOverflow,
    /// JSON serialization or deserialization failed.
    Serialization(String),
    /// Conversion from the source report has not been connected yet.
    SourceReportConversionUnavailable,
}

impl fmt::Display for EvaluationExportArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvaluationExportArchiveError {}
