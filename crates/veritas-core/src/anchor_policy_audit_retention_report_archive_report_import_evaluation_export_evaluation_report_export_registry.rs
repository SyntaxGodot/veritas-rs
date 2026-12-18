#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for evaluation-report export stores.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportExportStore,
    RetentionArchiveExportEvaluationReportExportStore,
};

/// Registered evaluation-report export store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRetentionArchiveExportEvaluationReportExportStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveExportEvaluationReportExportStore,
}

impl RegisteredRetentionArchiveExportEvaluationReportExportStore {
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
    ) -> &InMemoryRetentionArchiveExportEvaluationReportExportStore {
        &self.store
    }

    /// Returns mutable access to the underlying store.
    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveExportEvaluationReportExportStore {
        &mut self.store
    }
}

/// Registry of named evaluation-report export stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportExportRegistry {
    entries: BTreeMap<
        String,
        RegisteredRetentionArchiveExportEvaluationReportExportStore,
    >,
}

impl RetentionArchiveExportEvaluationReportExportRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an empty store and returns its initial revision.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportExportRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportExportRegistryError::EmptyName,
            );
        }

        if self.entries.contains_key(&name) {
            return Err(
                RetentionArchiveExportEvaluationReportExportRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        let entry = RegisteredRetentionArchiveExportEvaluationReportExportStore {
            name: name.clone(),
            revision: 1,
            store: InMemoryRetentionArchiveExportEvaluationReportExportStore::new(),
        };

        self.entries.insert(name, entry);
        Ok(1)
    }

    /// Returns a registered entry.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredRetentionArchiveExportEvaluationReportExportStore> {
        self.entries.get(name)
    }

    /// Returns mutable access to a registered entry.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredRetentionArchiveExportEvaluationReportExportStore> {
        self.entries.get_mut(name)
    }

    /// Replaces a store and increments its revision.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveExportEvaluationReportExportStore,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportExportRegistryError> {
        store.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportExportRegistryError::InvalidStore(
                error.to_string(),
            )
        })?;

        let entry = self.entries.get_mut(name).ok_or_else(|| {
            RetentionArchiveExportEvaluationReportExportRegistryError::NotFound(
                name.to_string(),
            )
        })?;

        let next_revision = entry.revision.checked_add(1).ok_or(
            RetentionArchiveExportEvaluationReportExportRegistryError::RevisionOverflow,
        )?;

        entry.store = store;
        entry.revision = next_revision;

        Ok(next_revision)
    }

    /// Removes a registered store.
    pub fn remove(
        &mut self,
        name: &str,
    ) -> Option<RegisteredRetentionArchiveExportEvaluationReportExportStore> {
        self.entries.remove(name)
    }

    /// Returns registered names in sorted order.
    pub fn names(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Returns all registered entries in sorted order.
    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveExportEvaluationReportExportStore,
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

    /// Validates all registered stores and their metadata.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportExportRegistryError> {
        for (name, entry) in &self.entries {
            if name.trim().is_empty() || entry.name != *name {
                return Err(
                    RetentionArchiveExportEvaluationReportExportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            if entry.revision == 0 {
                return Err(
                    RetentionArchiveExportEvaluationReportExportRegistryError::InvalidEntry(
                        name.clone(),
                    ),
                );
            }

            entry.store.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportExportRegistryError::InvalidStore(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the evaluation-report export registry.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportExportRegistryError {
    /// A registry name is empty or whitespace-only.
    #[error("registry name cannot be empty")]
    EmptyName,

    /// A registry name is already registered.
    #[error("registry name already registered: {0}")]
    AlreadyRegistered(String),

    /// A registry name was not found.
    #[error("registry entry not found: {0}")]
    NotFound(String),

    /// A registered store is invalid.
    #[error("invalid store: {0}")]
    InvalidStore(String),

    /// A registered entry has inconsistent metadata.
    #[error("invalid registry entry: {0}")]
    InvalidEntry(String),

    /// The revision counter cannot be incremented.
    #[error("registry revision overflow")]
    RevisionOverflow,
}
