use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_store::{
    InMemoryRetentionArchiveEvaluationReportImportStore,
    RetentionArchiveEvaluationReportImportStore,
    RetentionArchiveEvaluationReportImportStoreError,
};

/// Registry of named retention archive report import stores.
#[derive(Debug, Clone, Default)]
pub struct RetentionArchiveEvaluationReportImportRegistry {
    entries: BTreeMap<
        String,
        RegisteredRetentionArchiveEvaluationReportImportStore,
    >,
}

impl RetentionArchiveEvaluationReportImportRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new empty store under a unique name.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveEvaluationReportImportRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveEvaluationReportImportRegistryError::EmptyName,
            );
        }

        if self.entries.contains_key(&name) {
            return Err(
                RetentionArchiveEvaluationReportImportRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        let revision = 1;

        self.entries.insert(
            name.clone(),
            RegisteredRetentionArchiveEvaluationReportImportStore {
                name,
                revision,
                store: InMemoryRetentionArchiveEvaluationReportImportStore::new(),
            },
        );

        Ok(revision)
    }

    /// Returns a registered entry.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredRetentionArchiveEvaluationReportImportStore> {
        self.entries.get(name)
    }

    /// Returns a mutable registered entry.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredRetentionArchiveEvaluationReportImportStore> {
        self.entries.get_mut(name)
    }

    /// Replaces a store and increments its revision.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveEvaluationReportImportStore,
    ) -> Result<u64, RetentionArchiveEvaluationReportImportRegistryError> {
        store.validate().map_err(|error| {
            RetentionArchiveEvaluationReportImportRegistryError::InvalidStore(
                error.to_string(),
            )
        })?;

        let entry = self.entries.get_mut(name).ok_or_else(|| {
            RetentionArchiveEvaluationReportImportRegistryError::NotFound(
                name.to_owned(),
            )
        })?;

        let revision = entry.revision.checked_add(1).ok_or(
            RetentionArchiveEvaluationReportImportRegistryError::RevisionOverflow,
        )?;

        entry.store = store;
        entry.revision = revision;

        Ok(revision)
    }

    /// Removes a registered store.
    pub fn remove(
        &mut self,
        name: &str,
    ) -> Option<RegisteredRetentionArchiveEvaluationReportImportStore> {
        self.entries.remove(name)
    }

    /// Returns all registered names in sorted order.
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Returns an iterator over registered entries.
    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveEvaluationReportImportStore,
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

    /// Validates all registered stores.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportImportRegistryError> {
        for (name, entry) in &self.entries {
            if name.trim().is_empty() || entry.name != *name {
                return Err(
                    RetentionArchiveEvaluationReportImportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            if entry.revision == 0 {
                return Err(
                    RetentionArchiveEvaluationReportImportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            entry.store.validate().map_err(|error| {
                RetentionArchiveEvaluationReportImportRegistryError::InvalidStore(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// A named import store with revision metadata.
#[derive(Debug, Clone)]
pub struct RegisteredRetentionArchiveEvaluationReportImportStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveEvaluationReportImportStore,
}

impl RegisteredRetentionArchiveEvaluationReportImportStore {
    /// Returns the registered name.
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
    ) -> &InMemoryRetentionArchiveEvaluationReportImportStore {
        &self.store
    }

    /// Returns mutable access to the underlying store.
    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveEvaluationReportImportStore {
        &mut self.store
    }
}

/// Errors produced by the import registry.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportImportRegistryError {
    /// The registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyName,

    /// The name is already registered.
    #[error("registry entry already exists: {0}")]
    AlreadyRegistered(String),

    /// The requested name does not exist.
    #[error("registry entry not found: {0}")]
    NotFound(String),

    /// A registered store is invalid.
    #[error("invalid import store: {0}")]
    InvalidStore(String),

    /// A registry entry has inconsistent metadata.
    #[error("invalid registry entry: {0}")]
    InvalidEntry(String),

    /// The revision counter cannot be incremented.
    #[error("registry revision overflow")]
    RevisionOverflow,
}

impl From<RetentionArchiveEvaluationReportImportStoreError>
    for RetentionArchiveEvaluationReportImportRegistryError
{
    fn from(
        error: RetentionArchiveEvaluationReportImportStoreError,
    ) -> Self {
        Self::InvalidStore(error.to_string())
    }
}
