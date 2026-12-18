#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! In-memory storage for serialized evaluation-report exports.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export::{
    RetentionArchiveExportEvaluationReportExport,
};

/// Storage contract for evaluation-report exports.
pub trait RetentionArchiveExportEvaluationReportExportStore {
    /// Inserts an export under the supplied identifier.
    fn insert(
        &mut self,
        id: String,
        export: RetentionArchiveExportEvaluationReportExport,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportStoreError>;

    /// Retrieves an export by identifier.
    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportExport>;

    /// Removes an export by identifier.
    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportExport>;

    /// Returns the number of stored exports.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool;

    /// Validates every stored entry.
    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportStoreError>;
}

/// Deterministic in-memory implementation of the export store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InMemoryRetentionArchiveExportEvaluationReportExportStore {
    exports: BTreeMap<String, RetentionArchiveExportEvaluationReportExport>,
}

impl InMemoryRetentionArchiveExportEvaluationReportExportStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether an identifier exists.
    pub fn contains(&self, id: &str) -> bool {
        self.exports.contains_key(id)
    }

    /// Returns a mutable export reference.
    pub fn get_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut RetentionArchiveExportEvaluationReportExport> {
        self.exports.get_mut(id)
    }

    /// Clears all stored exports.
    pub fn clear(&mut self) {
        self.exports.clear();
    }

    /// Returns an iterator over identifiers and exports.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RetentionArchiveExportEvaluationReportExport,
        ),
    > {
        self.exports.iter()
    }

    /// Returns all identifiers in sorted order.
    pub fn export_ids(&self) -> Vec<String> {
        self.exports.keys().cloned().collect()
    }

    /// Builds a store from an iterator of identifier-export pairs.
    pub fn from_exports<I>(
        exports: I,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportExportStoreError>
    where
        I: IntoIterator<
            Item = (
                String,
                RetentionArchiveExportEvaluationReportExport,
            ),
        >,
    {
        let mut store = Self::new();

        for (id, export) in exports {
            store.insert(id, export)?;
        }

        Ok(store)
    }
}

impl RetentionArchiveExportEvaluationReportExportStore
    for InMemoryRetentionArchiveExportEvaluationReportExportStore
{
    fn insert(
        &mut self,
        id: String,
        export: RetentionArchiveExportEvaluationReportExport,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportStoreError> {
        if id.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportExportStoreError::EmptyIdentifier,
            );
        }

        export.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportExportStoreError::InvalidExport(
                error.to_string(),
            )
        })?;

        if self.exports.contains_key(&id) {
            return Err(
                RetentionArchiveExportEvaluationReportExportStoreError::DuplicateIdentifier(
                    id,
                ),
            );
        }

        self.exports.insert(id, export);
        Ok(())
    }

    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportExport> {
        self.exports.get(id)
    }

    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportExport> {
        self.exports.remove(id)
    }

    fn len(&self) -> usize {
        self.exports.len()
    }

    fn is_empty(&self) -> bool {
        self.exports.is_empty()
    }

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportStoreError> {
        for (id, export) in &self.exports {
            if id.trim().is_empty() {
                return Err(
                    RetentionArchiveExportEvaluationReportExportStoreError::EmptyIdentifier,
                );
            }

            export.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportExportStoreError::InvalidExport(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the evaluation-report export store.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportStoreError {
    /// An identifier is empty or whitespace-only.
    #[error("export identifier cannot be empty")]
    EmptyIdentifier,

    /// An identifier is already present.
    #[error("export identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// A stored export failed validation.
    #[error("invalid export: {0}")]
    InvalidExport(String),
}
