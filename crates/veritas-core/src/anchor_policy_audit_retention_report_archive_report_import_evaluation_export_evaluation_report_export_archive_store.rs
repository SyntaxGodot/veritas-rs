#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! In-memory storage for evaluation-report export archives.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive::{
    RetentionArchiveExportEvaluationReportExportArchive,
};

/// Storage contract for evaluation-report export archives.
pub trait RetentionArchiveExportEvaluationReportExportArchiveStore {
    /// Inserts an archive under an identifier.
    fn insert(
        &mut self,
        id: String,
        archive: RetentionArchiveExportEvaluationReportExportArchive,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveStoreError>;

    /// Retrieves an archive by identifier.
    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportExportArchive>;

    /// Removes an archive by identifier.
    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportExportArchive>;

    /// Returns the number of stored archives.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool;

    /// Validates every stored archive.
    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveStoreError>;
}

/// Deterministic in-memory archive store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore {
    archives: BTreeMap<String, RetentionArchiveExportEvaluationReportExportArchive>,
}

impl InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore {
    /// Creates an empty archive store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether an identifier exists.
    pub fn contains(&self, id: &str) -> bool {
        self.archives.contains_key(id)
    }

    /// Returns mutable access to a stored archive.
    pub fn get_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut RetentionArchiveExportEvaluationReportExportArchive> {
        self.archives.get_mut(id)
    }

    /// Removes every archive.
    pub fn clear(&mut self) {
        self.archives.clear();
    }

    /// Returns entries in identifier order.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RetentionArchiveExportEvaluationReportExportArchive,
        ),
    > {
        self.archives.iter()
    }

    /// Returns identifiers in sorted order.
    pub fn archive_ids(&self) -> Vec<String> {
        self.archives.keys().cloned().collect()
    }

    /// Builds a store from archive entries.
    pub fn from_archives<I>(
        archives: I,
    ) -> Result<
        Self,
        RetentionArchiveExportEvaluationReportExportArchiveStoreError,
    >
    where
        I: IntoIterator<
            Item = (
                String,
                RetentionArchiveExportEvaluationReportExportArchive,
            ),
        >,
    {
        let mut store = Self::new();

        for (id, archive) in archives {
            store.insert(id, archive)?;
        }

        Ok(store)
    }
}

impl RetentionArchiveExportEvaluationReportExportArchiveStore
    for InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore
{
    fn insert(
        &mut self,
        id: String,
        archive: RetentionArchiveExportEvaluationReportExportArchive,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveStoreError> {
        if id.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveStoreError::EmptyIdentifier,
            );
        }

        archive.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportExportArchiveStoreError::InvalidArchive(
                error.to_string(),
            )
        })?;

        if self.archives.contains_key(&id) {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveStoreError::DuplicateIdentifier(
                    id,
                ),
            );
        }

        self.archives.insert(id, archive);
        Ok(())
    }

    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportExportArchive> {
        self.archives.get(id)
    }

    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportExportArchive> {
        self.archives.remove(id)
    }

    fn len(&self) -> usize {
        self.archives.len()
    }

    fn is_empty(&self) -> bool {
        self.archives.is_empty()
    }

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveStoreError> {
        for (id, archive) in &self.archives {
            if id.trim().is_empty() {
                return Err(
                    RetentionArchiveExportEvaluationReportExportArchiveStoreError::EmptyIdentifier,
                );
            }

            archive.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportExportArchiveStoreError::InvalidArchive(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the evaluation-report export archive store.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportArchiveStoreError {
    /// An identifier is empty or whitespace-only.
    #[error("archive identifier cannot be empty")]
    EmptyIdentifier,

    /// An identifier already exists.
    #[error("archive identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// An archive failed validation.
    #[error("invalid archive: {0}")]
    InvalidArchive(String),
}
