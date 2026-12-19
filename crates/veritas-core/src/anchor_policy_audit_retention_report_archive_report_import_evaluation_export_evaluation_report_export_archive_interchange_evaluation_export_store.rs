#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Storage for archive interchange evaluation report exports.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
};

/// Storage contract for interchange evaluation exports.
pub trait RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
    /// Inserts an export under the supplied identifier.
    fn insert(
        &mut self,
        id: String,
        export: RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError>;

    /// Retrieves an export by identifier.
    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport>;

    /// Removes an export by identifier.
    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport>;

    /// Returns the number of stored exports.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Validates all stored exports.
    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError>;
}

/// In-memory export store backed by an ordered map.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
    exports: BTreeMap<
        String,
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
    >,
}

impl InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether an identifier exists.
    pub fn contains(&self, id: &str) -> bool {
        self.exports.contains_key(id)
    }

    /// Returns mutable access to an export.
    pub fn get_mut(
        &mut self,
        id: &str,
    ) -> Option<
        &mut RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
    > {
        self.exports.get_mut(id)
    }

    /// Clears all stored exports.
    pub fn clear(&mut self) {
        self.exports.clear();
    }

    /// Iterates over identifiers and exports in sorted order.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
        ),
    > {
        self.exports.iter()
    }

    /// Returns all stored identifiers in sorted order.
    pub fn export_ids(&self) -> Vec<String> {
        self.exports.keys().cloned().collect()
    }

    /// Creates a store from existing exports.
    pub fn from_exports<I>(
        exports: I,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError>
    where
        I: IntoIterator<
            Item = (
                String,
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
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

impl RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore
    for InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore
{
    fn insert(
        &mut self,
        id: String,
        export: RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError> {
        if id.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::EmptyIdentifier,
            );
        }

        export.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::InvalidExport(
                error.to_string(),
            )
        })?;

        if self.exports.contains_key(&id) {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::DuplicateIdentifier(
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
    ) -> Option<&RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport> {
        self.exports.get(id)
    }

    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExport> {
        self.exports.remove(id)
    }

    fn len(&self) -> usize {
        self.exports.len()
    }

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError> {
        for (id, export) in &self.exports {
            if id.trim().is_empty() {
                return Err(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::EmptyIdentifier,
                );
            }

            export.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError::InvalidExport(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by interchange evaluation export storage.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStoreError {
    /// An identifier is empty.
    #[error("export identifier cannot be empty")]
    EmptyIdentifier,

    /// An identifier already exists.
    #[error("export identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// An export failed validation.
    #[error("invalid evaluation export: {0}")]
    InvalidExport(String),
}
