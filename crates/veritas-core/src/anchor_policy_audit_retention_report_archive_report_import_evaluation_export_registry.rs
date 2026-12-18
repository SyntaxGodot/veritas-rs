#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for named import-evaluation export stores.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_store::{
    InMemoryRetentionArchiveReportImportEvaluationExportStore,
    RetentionArchiveReportImportEvaluationExportStore,
    RetentionArchiveReportImportEvaluationExportStoreError,
};

/// A named export store registered in the registry.
#[derive(Debug, Clone)]
pub struct RegisteredRetentionArchiveReportImportEvaluationExportStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveReportImportEvaluationExportStore,
}

impl RegisteredRetentionArchiveReportImportEvaluationExportStore {
    /// Returns the registered store name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the current revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the underlying store.
    pub fn store(
        &self,
    ) -> &InMemoryRetentionArchiveReportImportEvaluationExportStore {
        &self.store
    }

    /// Returns mutable access to the underlying store.
    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveReportImportEvaluationExportStore {
        &mut self.store
    }
}

/// Registry of named export stores.
#[derive(Debug, Clone, Default)]
pub struct RetentionArchiveReportImportEvaluationExportRegistry {
    entries: BTreeMap<
        String,
        RegisteredRetentionArchiveReportImportEvaluationExportStore,
    >,
}

impl RetentionArchiveReportImportEvaluationExportRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new empty store.
    ///
    /// The first revision is one.
    pub fn register(
        &mut self,
        name: &str,
    ) -> Result<
        u64,
        RetentionArchiveReportImportEvaluationExportRegistryError,
    > {
        if name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationExportRegistryError::EmptyName,
            );
        }

        if self.entries.contains_key(name) {
            return Err(
                RetentionArchiveReportImportEvaluationExportRegistryError::AlreadyRegistered(
                    name.to_owned(),
                ),
            );
        }

        let entry =
            RegisteredRetentionArchiveReportImportEvaluationExportStore {
                name: name.to_owned(),
                revision: 1,
                store: InMemoryRetentionArchiveReportImportEvaluationExportStore::new(),
            };

        self.entries.insert(name.to_owned(), entry);
        Ok(1)
    }

    /// Returns a registered store.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<
        &RegisteredRetentionArchiveReportImportEvaluationExportStore,
    > {
        self.entries.get(name)
    }

    /// Returns mutable access to a registered store.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<
        &mut RegisteredRetentionArchiveReportImportEvaluationExportStore,
    > {
        self.entries.get_mut(name)
    }

    /// Replaces a registered store and increments its revision.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveReportImportEvaluationExportStore,
    ) -> Result<
        u64,
        RetentionArchiveReportImportEvaluationExportRegistryError,
    > {
        if name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationExportRegistryError::EmptyName,
            );
        }

        store.validate().map_err(|error| {
            RetentionArchiveReportImportEvaluationExportRegistryError::InvalidStore(
                error.to_string(),
            )
        })?;

        let entry = self.entries.get_mut(name).ok_or_else(|| {
            RetentionArchiveReportImportEvaluationExportRegistryError::NotFound(
                name.to_owned(),
            )
        })?;

        let next_revision = entry.revision.checked_add(1).ok_or(
            RetentionArchiveReportImportEvaluationExportRegistryError::RevisionOverflow,
        )?;

        entry.store = store;
        entry.revision = next_revision;

        Ok(next_revision)
    }

    /// Removes a registered store.
    pub fn remove(
        &mut self,
        name: &str,
    ) -> Option<
        RegisteredRetentionArchiveReportImportEvaluationExportStore,
    > {
        self.entries.remove(name)
    }

    /// Returns registered names in sorted order.
    pub fn names(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    /// Iterates over registered stores in sorted order.
    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveReportImportEvaluationExportStore,
        ),
    > {
        self.entries.iter()
    }

    /// Returns the number of registered stores.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Validates every registered store and entry.
    pub fn validate(
        &self,
    ) -> Result<
        (),
        RetentionArchiveReportImportEvaluationExportRegistryError,
    > {
        for (name, entry) in &self.entries {
            if name.trim().is_empty() || entry.name != *name {
                return Err(
                    RetentionArchiveReportImportEvaluationExportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            if entry.revision == 0 {
                return Err(
                    RetentionArchiveReportImportEvaluationExportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            entry.store.validate().map_err(|error| {
                RetentionArchiveReportImportEvaluationExportRegistryError::InvalidStore(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the export store registry.
#[derive(Debug, Error)]
pub enum RetentionArchiveReportImportEvaluationExportRegistryError {
    /// The registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyName,

    /// A registry with the name already exists.
    #[error("registry already registered: {0}")]
    AlreadyRegistered(String),

    /// The requested registry does not exist.
    #[error("registry not found: {0}")]
    NotFound(String),

    /// A registered store failed validation.
    #[error("invalid export store: {0}")]
    InvalidStore(String),

    /// A registered entry is inconsistent.
    #[error("invalid registry entry: {0}")]
    InvalidEntry(String),

    /// The revision counter cannot be incremented.
    #[error("registry revision overflow")]
    RevisionOverflow,
}

/// Convenience conversion for store validation errors.
impl From<RetentionArchiveReportImportEvaluationExportStoreError>
    for RetentionArchiveReportImportEvaluationExportRegistryError
{
    fn from(
        error: RetentionArchiveReportImportEvaluationExportStoreError,
    ) -> Self {
        Self::InvalidStore(error.to_string())
    }
}
