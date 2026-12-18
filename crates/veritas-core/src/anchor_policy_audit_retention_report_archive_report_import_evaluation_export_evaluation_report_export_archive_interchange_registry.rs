#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Registry for named archive interchange collections.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange::{
    RetentionArchiveExportEvaluationReportArchiveInterchange,
};

/// A registered archive interchange collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange {
    name: String,
    revision: u64,
    entries: BTreeMap<String, RetentionArchiveExportEvaluationReportArchiveInterchange>,
}

impl RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange {
    /// Returns the collection name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the collection revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of interchange entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an interchange entry by identifier.
    pub fn get(
        &self,
        id: &str,
    ) -> Option<&RetentionArchiveExportEvaluationReportArchiveInterchange> {
        self.entries.get(id)
    }

    /// Returns all entry identifiers in sorted order.
    pub fn ids(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Iterates over all entries in sorted order.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RetentionArchiveExportEvaluationReportArchiveInterchange,
        ),
    > {
        self.entries.iter()
    }
}

/// Registry of named archive interchange collections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry {
    collections: BTreeMap<
        String,
        RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange,
    >,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an empty interchange collection.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::EmptyName,
            );
        }

        if self.collections.contains_key(&name) {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        self.collections.insert(
            name.clone(),
            RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange {
                name,
                revision: 1,
                entries: BTreeMap::new(),
            },
        );

        Ok(1)
    }

    /// Returns a registered collection.
    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange> {
        self.collections.get(name)
    }

    /// Returns mutable access to a registered collection.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange> {
        self.collections.get_mut(name)
    }

    /// Inserts an interchange entry and increments the collection revision.
    pub fn insert(
        &mut self,
        collection_name: &str,
        id: impl Into<String>,
        interchange: RetentionArchiveExportEvaluationReportArchiveInterchange,
    ) -> Result<u64, RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError> {
        interchange.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::InvalidInterchange(
                error.to_string(),
            )
        })?;

        let id = id.into();

        if id.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::EmptyIdentifier,
            );
        }

        let collection = self.collections.get_mut(collection_name).ok_or_else(|| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::NotFound(
                collection_name.to_string(),
            )
        })?;

        if collection.entries.contains_key(&id) {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::DuplicateIdentifier(
                    id,
                ),
            );
        }

        let next_revision = collection.revision.checked_add(1).ok_or(
            RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::RevisionOverflow,
        )?;

        collection.entries.insert(id, interchange);
        collection.revision = next_revision;

        Ok(next_revision)
    }

    /// Removes an interchange entry and increments the collection revision.
    pub fn remove(
        &mut self,
        collection_name: &str,
        id: &str,
    ) -> Result<
        Option<RetentionArchiveExportEvaluationReportArchiveInterchange>,
        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError,
    > {
        let collection = self.collections.get_mut(collection_name).ok_or_else(|| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::NotFound(
                collection_name.to_string(),
            )
        })?;

        if !collection.entries.contains_key(id) {
            return Ok(None);
        }

        let next_revision = collection.revision.checked_add(1).ok_or(
            RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::RevisionOverflow,
        )?;

        let removed = collection.entries.remove(id);
        collection.revision = next_revision;

        Ok(removed)
    }

    /// Removes an entire collection.
    pub fn unregister(
        &mut self,
        name: &str,
    ) -> Option<RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange> {
        self.collections.remove(name)
    }

    /// Returns registered collection names in sorted order.
    pub fn names(&self) -> Vec<String> {
        self.collections.keys().cloned().collect()
    }

    /// Iterates over registered collections in sorted order.
    pub fn iter(
        &self,
    ) -> impl Iterator<
        Item = (
            &String,
            &RegisteredRetentionArchiveExportEvaluationReportArchiveInterchange,
        ),
    > {
        self.collections.iter()
    }

    /// Returns the number of registered collections.
    pub fn len(&self) -> usize {
        self.collections.len()
    }

    /// Returns whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.collections.is_empty()
    }

    /// Validates all collection metadata and interchange entries.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError> {
        for (name, collection) in &self.collections {
            if name.trim().is_empty() || collection.name != *name {
                return Err(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::InvalidCollection(
                        name.clone(),
                    ),
                );
            }

            if collection.revision == 0 {
                return Err(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::InvalidCollection(
                        name.clone(),
                    ),
                );
            }

            for (id, interchange) in &collection.entries {
                if id.trim().is_empty() {
                    return Err(
                        RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::EmptyIdentifier,
                    );
                }

                interchange.validate().map_err(|error| {
                    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError::InvalidInterchange(
                        error.to_string(),
                    )
                })?;
            }
        }

        Ok(())
    }
}

/// Errors produced by the archive interchange registry.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeRegistryError {
    /// A collection name is empty.
    #[error("collection name cannot be empty")]
    EmptyName,

    /// A collection name is already registered.
    #[error("collection already registered: {0}")]
    AlreadyRegistered(String),

    /// A requested collection does not exist.
    #[error("collection not found: {0}")]
    NotFound(String),

    /// An entry identifier is empty.
    #[error("interchange identifier cannot be empty")]
    EmptyIdentifier,

    /// An entry identifier already exists.
    #[error("interchange identifier already exists: {0}")]
    DuplicateIdentifier(String),

    /// An interchange entry is invalid.
    #[error("invalid interchange entry: {0}")]
    InvalidInterchange(String),

    /// A collection has inconsistent metadata.
    #[error("invalid collection metadata: {0}")]
    InvalidCollection(String),

    /// A collection revision cannot be incremented.
    #[error("collection revision overflow")]
    RevisionOverflow,
}
