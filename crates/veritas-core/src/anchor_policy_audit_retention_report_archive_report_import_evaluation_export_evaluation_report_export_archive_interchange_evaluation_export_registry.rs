#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for archive interchange evaluation export stores.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_store::{
    InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
};

/// A registered export store and its revision.
#[derive(Debug, Clone)]
pub struct RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
}

impl RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
    /// Returns the registered name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the current revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the export store.
    pub fn store(
        &self,
    ) -> &InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
        &self.store
    }

    /// Returns mutable access to the export store.
    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
        &mut self.store
    }
}

/// Registry of named archive interchange evaluation export stores.
#[derive(Debug, Clone, Default)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry {
    stores: BTreeMap<
        String,
        RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    >,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new empty export store.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::EmptyName,
            );
        }

        if self.stores.contains_key(&name) {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        let entry =
            RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore {
                name: name.clone(),
                revision: 1,
                store: InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore::new(),
            };

        self.stores.insert(name, entry);
        Ok(1)
    }

    /// Returns a registered entry.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<
        &RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    > {
        self.stores.get(name)
    }

    /// Returns mutable access to a registered entry.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<
        &mut RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    > {
        self.stores.get_mut(name)
    }

    /// Replaces a registered store and increments its revision.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError> {
        store.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::InvalidStore(
                error.to_string(),
            )
        })?;

        let entry = self.stores.get_mut(name).ok_or_else(|| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::NotFound(
                name.to_owned(),
            )
        })?;

        let next_revision = entry.revision.checked_add(1).ok_or(
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::RevisionOverflow,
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
        RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
    > {
        self.stores.remove(name)
    }

    /// Returns registered names in sorted order.
    pub fn names(&self) -> Vec<String> {
        self.stores.keys().cloned().collect()
    }

    /// Iterates over registered entries in sorted order.
    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportStore,
        ),
    > {
        self.stores.iter()
    }

    /// Returns the number of registered stores.
    pub fn len(&self) -> usize {
        self.stores.len()
    }

    /// Returns whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty()
    }

    /// Validates all registered stores and their metadata.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError> {
        for (key, entry) in &self.stores {
            if key.trim().is_empty() || entry.name.trim().is_empty() {
                return Err(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::EmptyName,
                );
            }

            if key != &entry.name || entry.revision == 0 {
                return Err(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::InvalidEntry(
                        key.clone(),
                    ),
                );
            }

            entry.store.validate().map_err(|error| {
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError::InvalidStore(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}

/// Errors produced by the export registry.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistryError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyName,

    /// A registry name is already registered.
    #[error("registry name already exists: {0}")]
    AlreadyRegistered(String),

    /// A requested registry entry does not exist.
    #[error("registry entry not found: {0}")]
    NotFound(String),

    /// A registered store is invalid.
    #[error("invalid export store: {0}")]
    InvalidStore(String),

    /// A registered entry contains inconsistent metadata.
    #[error("invalid registry entry: {0}")]
    InvalidEntry(String),

    /// A revision counter overflowed.
    #[error("registry revision overflow")]
    RevisionOverflow,
}
