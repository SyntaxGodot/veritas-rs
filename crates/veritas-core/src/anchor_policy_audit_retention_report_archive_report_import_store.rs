use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
    RetentionArchiveEvaluationReportImportError,
};

/// Storage contract for imported retention archive evaluation reports.
pub trait RetentionArchiveEvaluationReportImportStore {
    /// Inserts an import under a unique identifier.
    fn insert(
        &mut self,
        id: String,
        imported: RetentionArchiveEvaluationReportImport,
    ) -> Result<(), RetentionArchiveEvaluationReportImportStoreError>;

    /// Retrieves an import by identifier.
    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveEvaluationReportImport>;

    /// Removes an import by identifier.
    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveEvaluationReportImport>;

    /// Returns the number of stored imports.
    fn len(&self) -> usize;

    /// Returns whether the store is empty.
    fn is_empty(&self) -> bool;

    /// Returns all stored identifiers.
    fn import_ids(&self) -> Vec<String>;

    /// Validates every stored import.
    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportImportStoreError>;
}

/// In-memory implementation of the import store.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRetentionArchiveEvaluationReportImportStore {
    imports: BTreeMap<String, RetentionArchiveEvaluationReportImport>,
}

impl InMemoryRetentionArchiveEvaluationReportImportStore {
    /// Creates an empty import store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns whether an identifier exists.
    pub fn contains(&self, id: &str) -> bool {
        self.imports.contains_key(id)
    }

    /// Returns a mutable reference to an import.
    pub fn get_mut(
        &mut self,
        id: &str,
    ) -> Option<&mut RetentionArchiveEvaluationReportImport> {
        self.imports.get_mut(id)
    }

    /// Removes every stored import.
    pub fn clear(&mut self) {
        self.imports.clear();
    }

    /// Returns an iterator over stored imports.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (&String, &RetentionArchiveEvaluationReportImport),
    > {
        self.imports.iter()
    }

    /// Creates a store from a collection of imports.
    pub fn from_imports(
        imports: impl IntoIterator<
            Item = (String, RetentionArchiveEvaluationReportImport),
        >,
    ) -> Result<Self, RetentionArchiveEvaluationReportImportStoreError> {
        let mut store = Self::new();

        for (id, imported) in imports {
            store.insert(id, imported)?;
        }

        Ok(store)
    }
}

impl RetentionArchiveEvaluationReportImportStore
    for InMemoryRetentionArchiveEvaluationReportImportStore
{
    fn insert(
        &mut self,
        id: String,
        imported: RetentionArchiveEvaluationReportImport,
    ) -> Result<(), RetentionArchiveEvaluationReportImportStoreError> {
        if id.trim().is_empty() {
            return Err(
                RetentionArchiveEvaluationReportImportStoreError::EmptyIdentifier,
            );
        }

        imported.validate().map_err(|error| {
            RetentionArchiveEvaluationReportImportStoreError::InvalidImport(
                error.to_string(),
            )
        })?;

        if self.imports.contains_key(&id) {
            return Err(
                RetentionArchiveEvaluationReportImportStoreError::DuplicateIdentifier(
                    id,
                ),
            );
        }

        self.imports.insert(id, imported);
        Ok(())
    }

    fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveEvaluationReportImport> {
        self.imports.get(id)
    }

    fn remove(
        &mut self,
        id: &str,
    ) -> Option<RetentionArchiveEvaluationReportImport> {
        self.imports.remove(id)
    }

    fn len(&self) -> usize {
        self.imports.len()
    }

    fn is_empty(&self) -> bool {
        self.imports.is_empty()
    }

    fn import_ids(&self) -> Vec<String> {
        self.imports.keys().cloned().collect()
    }

    fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportImportStoreError> {
        for imported in self.imports.values() {
            imported.validate().map_err(|error| {
                RetentionArchiveEvaluationReportImportStoreError::InvalidImport(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the import store.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportImportStoreError {
    /// An identifier was empty.
    #[error("import identifier cannot be empty")]
    EmptyIdentifier,

    /// An identifier already exists.
    #[error("import identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// A stored import failed validation.
    #[error("invalid imported report: {0}")]
    InvalidImport(String),
}

impl From<RetentionArchiveEvaluationReportImportError>
    for RetentionArchiveEvaluationReportImportStoreError
{
    fn from(
        error: RetentionArchiveEvaluationReportImportError,
    ) -> Self {
        Self::InvalidImport(error.to_string())
    }
}
