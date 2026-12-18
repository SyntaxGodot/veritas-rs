#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! In-memory storage for import-evaluation report exports.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export::{
    RetentionArchiveReportImportEvaluationExport,
};

/// Storage contract for import-evaluation report exports.
pub trait RetentionArchiveReportImportEvaluationExportStore {
    /// Inserts an export under a unique identifier.
    fn insert(
        &mut self,
        id: &str,
        export: RetentionArchiveReportImportEvaluationExport,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportStoreError>;

    /// Retrieves an export.
    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveReportImportEvaluationExport>;

    /// Removes an export.
    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveReportImportEvaluationExport>;

    /// Returns the number of stored exports.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool;

    /// Returns all stored identifiers in sorted order.
    fn export_ids(&self) -> Vec<&str>;

    /// Validates every stored export.
    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportStoreError>;
}

/// In-memory implementation backed by a sorted map.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRetentionArchiveReportImportEvaluationExportStore {
    exports: BTreeMap<
        String,
        RetentionArchiveReportImportEvaluationExport,
    >,
}

impl InMemoryRetentionArchiveReportImportEvaluationExportStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether an identifier exists.
    pub fn contains(&self, id: &str) -> bool {
        self.exports.contains_key(id)
    }

    /// Returns mutable access to a stored export.
    pub fn get_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut RetentionArchiveReportImportEvaluationExport> {
        self.exports.get_mut(id)
    }

    /// Removes every stored export.
    pub fn clear(&mut self) {
        self.exports.clear();
    }

    /// Iterates over stored exports in identifier order.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RetentionArchiveReportImportEvaluationExport,
        ),
    > {
        self.exports.iter()
    }

    /// Constructs a store from existing exports.
    pub fn from_exports<I>(
        exports: I,
    ) -> Result<Self, RetentionArchiveReportImportEvaluationExportStoreError>
    where
        I: IntoIterator<
            Item = (
                String,
                RetentionArchiveReportImportEvaluationExport,
            ),
        >,
    {
        let mut store = Self::new();

        for (id, export) in exports {
            store.insert(&id, export)?;
        }

        store.validate()?;
        Ok(store)
    }
}

impl RetentionArchiveReportImportEvaluationExportStore
    for InMemoryRetentionArchiveReportImportEvaluationExportStore
{
    fn insert(
        &mut self,
        id: &str,
        export: RetentionArchiveReportImportEvaluationExport,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportStoreError> {
        if id.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationExportStoreError::EmptyIdentifier,
            );
        }

        if self.exports.contains_key(id) {
            return Err(
                RetentionArchiveReportImportEvaluationExportStoreError::DuplicateIdentifier(
                    id.to_owned(),
                ),
            );
        }

        export.validate().map_err(|error| {
            RetentionArchiveReportImportEvaluationExportStoreError::InvalidExport(
                error.to_string(),
            )
        })?;

        self.exports.insert(id.to_owned(), export);
        Ok(())
    }

    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveReportImportEvaluationExport> {
        self.exports.get(id)
    }

    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveReportImportEvaluationExport> {
        self.exports.remove(id)
    }

    fn len(&self) -> usize {
        self.exports.len()
    }

    fn is_empty(&self) -> bool {
        self.exports.is_empty()
    }

    fn export_ids(&self) -> Vec<&str> {
        self.exports.keys().map(String::as_str).collect()
    }

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportStoreError> {
        for (id, export) in &self.exports {
            if id.trim().is_empty() {
                return Err(
                    RetentionArchiveReportImportEvaluationExportStoreError::EmptyIdentifier,
                );
            }

            export.validate().map_err(|error| {
                RetentionArchiveReportImportEvaluationExportStoreError::InvalidExport(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the export store.
#[derive(Debug, Error)]
pub enum RetentionArchiveReportImportEvaluationExportStoreError {
    /// An identifier is empty.
    #[error("export identifier cannot be empty")]
    EmptyIdentifier,

    /// An identifier already exists.
    #[error("export identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// An export failed validation.
    #[error("invalid export: {0}")]
    InvalidExport(String),
}
