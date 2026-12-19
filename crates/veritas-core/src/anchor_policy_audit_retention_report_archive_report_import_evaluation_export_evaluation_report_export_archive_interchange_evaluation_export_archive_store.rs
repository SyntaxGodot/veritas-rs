#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! In-memory storage for evaluation export interchange archives.

use std::collections::BTreeMap;
use std::fmt;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive::{
    EvaluationExportArchiveError,
    RetentionArchiveInterchangeEvaluationExportArchive,
};

/// Storage interface for evaluation export archives.
pub trait EvaluationExportArchiveStore {
    /// Inserts an archive into the store.
    fn insert(
        &mut self,
        archive: RetentionArchiveInterchangeEvaluationExportArchive,
    ) -> Result<(), EvaluationExportArchiveStoreError>;

    /// Retrieves an archive by identifier.
    fn get(
        &self,
        archive_id: &str,
    ) -> Option<&RetentionArchiveInterchangeEvaluationExportArchive>;

    /// Removes an archive by identifier.
    fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<RetentionArchiveInterchangeEvaluationExportArchive>;

    /// Returns the number of stored archives.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool;

    /// Validates every stored archive.
    fn validate(&self) -> Result<(), EvaluationExportArchiveStoreError>;
}

/// In-memory archive store backed by an ordered map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InMemoryEvaluationExportArchiveStore {
    archives: BTreeMap<String, RetentionArchiveInterchangeEvaluationExportArchive>,
}

impl InMemoryEvaluationExportArchiveStore {
    /// Creates an empty archive store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all archive identifiers in deterministic order.
    pub fn archive_ids(&self) -> impl Iterator<Item = &str> {
        self.archives.keys().map(String::as_str)
    }

    /// Returns the number of stored archives.
    pub fn len(&self) -> usize {
        self.archives.len()
    }

    /// Returns whether the store contains no archives.
    pub fn is_empty(&self) -> bool {
        self.archives.is_empty()
    }

    /// Returns an archive by identifier.
    pub fn get(
        &self,
        archive_id: &str,
    ) -> Option<&RetentionArchiveInterchangeEvaluationExportArchive> {
        self.archives.get(archive_id)
    }

    /// Removes and returns an archive by identifier.
    pub fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<RetentionArchiveInterchangeEvaluationExportArchive> {
        self.archives.remove(archive_id)
    }

    /// Inserts an archive after validating it.
    pub fn insert(
        &mut self,
        archive: RetentionArchiveInterchangeEvaluationExportArchive,
    ) -> Result<(), EvaluationExportArchiveStoreError> {
        archive.validate()?;

        let archive_id = archive.archive_id().to_owned();

        if self.archives.contains_key(&archive_id) {
            return Err(EvaluationExportArchiveStoreError::DuplicateArchiveId(
                archive_id,
            ));
        }

        self.archives.insert(archive_id, archive);
        Ok(())
    }

    /// Validates every archive and verifies key consistency.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveStoreError> {
        for (key, archive) in &self.archives {
            archive.validate()?;

            if key != archive.archive_id() {
                return Err(EvaluationExportArchiveStoreError::KeyMismatch {
                    key: key.clone(),
                    archive_id: archive.archive_id().to_owned(),
                });
            }
        }

        Ok(())
    }
}

impl EvaluationExportArchiveStore for InMemoryEvaluationExportArchiveStore {
    fn insert(
        &mut self,
        archive: RetentionArchiveInterchangeEvaluationExportArchive,
    ) -> Result<(), EvaluationExportArchiveStoreError> {
        InMemoryEvaluationExportArchiveStore::insert(self, archive)
    }

    fn get(
        &self,
        archive_id: &str,
    ) -> Option<&RetentionArchiveInterchangeEvaluationExportArchive> {
        InMemoryEvaluationExportArchiveStore::get(self, archive_id)
    }

    fn remove(
        &mut self,
        archive_id: &str,
    ) -> Option<RetentionArchiveInterchangeEvaluationExportArchive> {
        InMemoryEvaluationExportArchiveStore::remove(self, archive_id)
    }

    fn len(&self) -> usize {
        InMemoryEvaluationExportArchiveStore::len(self)
    }

    fn is_empty(&self) -> bool {
        InMemoryEvaluationExportArchiveStore::is_empty(self)
    }

    fn validate(&self) -> Result<(), EvaluationExportArchiveStoreError> {
        InMemoryEvaluationExportArchiveStore::validate(self)
    }
}

/// Errors returned by the evaluation export archive store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveStoreError {
    /// An archive identifier already exists.
    DuplicateArchiveId(String),
    /// A map key differs from the archive identifier.
    KeyMismatch {
        /// The key used by the store.
        key: String,
        /// The identifier stored in the archive.
        archive_id: String,
    },
    /// An archive failed validation.
    InvalidArchive(EvaluationExportArchiveError),
}

impl From<EvaluationExportArchiveError> for EvaluationExportArchiveStoreError {
    fn from(error: EvaluationExportArchiveError) -> Self {
        Self::InvalidArchive(error)
    }
}

impl fmt::Display for EvaluationExportArchiveStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvaluationExportArchiveStoreError {}
