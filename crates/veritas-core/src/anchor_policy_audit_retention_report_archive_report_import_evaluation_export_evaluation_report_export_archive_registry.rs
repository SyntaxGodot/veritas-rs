#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for evaluation-report export archive stores.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
    RetentionArchiveExportEvaluationReportExportArchiveStore,
};

/// A registered evaluation-report export archive store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
}

impl RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore {
    /// Returns the registry name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the current revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the archive store.
    pub fn store(
        &self,
    ) -> &InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore {
        &self.store
    }

    /// Returns mutable access to the archive store.
    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore {
        &mut self.store
    }
}

/// Registry of named evaluation-report export archive stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportExportArchiveRegistry {
    entries: BTreeMap<
        String,
        RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore,
    >,
}

impl RetentionArchiveExportEvaluationReportExportArchiveRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an empty archive store.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportExportArchiveRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveRegistryError::EmptyName,
            );
        }

        if self.entries.contains_key(&name) {
            return Err(
                RetentionArchiveExportEvaluationReportExportArchiveRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        self.entries.insert(
            name.clone(),
            RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore {
                name,
                revision: 1,
                store: InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore::new(),
            },
        );

        Ok(1)
    }

    /// Returns a registered entry.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore> {
        self.entries.get(name)
    }

    /// Returns mutable access to a registered entry.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore> {
        self.entries.get_mut(name)
    }

    /// Replaces a store and increments its revision.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveExportEvaluationReportExportArchiveStore,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportExportArchiveRegistryError> {
        store.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportExportArchiveRegistryError::InvalidStore(
                error.to_string(),
            )
        })?;

        let entry = self.entries.get_mut(name).ok_or_else(|| {
            RetentionArchiveExportEvaluationReportExportArchiveRegistryError::NotFound(
                name.to_string(),
            )
        })?;

        let next_revision = entry.revision.checked_add(1).ok_or(
            RetentionArchiveExportEvaluationReportExportArchiveRegistryError::RevisionOverflow,
        )?;

        entry.store = store;
        entry.revision = next_revision;

        Ok(next_revision)
    }

    /// Removes a registered archive store.
    pub fn remove(
        &mut self,
        name: &str,
    ) -> Option<RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore> {
        self.entries.remove(name)
    }

    /// Returns registered names in sorted order.
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Iterates over registered entries in sorted order.
    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveExportEvaluationReportExportArchiveStore,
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

    /// Validates registry metadata and all registered stores.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportArchiveRegistryError> {
        for (name, entry) in &self.entries {
            if name.trim().is_empty() || entry.name != *name {
                return Err(
                    RetentionArchiveExportEvaluationReportExportArchiveRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            if entry.revision == 0 {
                return Err(
                    RetentionArchiveExportEvaluationReportExportArchiveRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            entry.store.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportExportArchiveRegistryError::InvalidStore(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the evaluation-report export archive registry.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportArchiveRegistryError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyName,

    /// A registry name is already registered.
    #[error("registry name already registered: {0}")]
    AlreadyRegistered(String),

    /// A registry entry does not exist.
    #[error("registry entry not found: {0}")]
    NotFound(String),

    /// A registered store is invalid.
    #[error("invalid archive store: {0}")]
    InvalidStore(String),

    /// A registry entry has inconsistent metadata.
    #[error("invalid registry entry: {0}")]
    InvalidEntry(String),

    /// A revision counter cannot be incremented.
    #[error("registry revision overflow")]
    RevisionOverflow,
}
