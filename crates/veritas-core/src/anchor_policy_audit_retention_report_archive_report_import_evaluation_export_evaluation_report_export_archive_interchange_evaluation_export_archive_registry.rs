#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Registry for named evaluation export archive stores.

use std::collections::BTreeMap;
use std::fmt;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_store::{
    EvaluationExportArchiveStore,
    EvaluationExportArchiveStoreError,
    InMemoryEvaluationExportArchiveStore,
};

/// A named archive store registered in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationExportArchiveRegistryEntry {
    name: String,
    revision: u64,
    store: InMemoryEvaluationExportArchiveStore,
}

impl EvaluationExportArchiveRegistryEntry {
    /// Returns the registry entry name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the entry revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the archive store.
    pub fn store(&self) -> &InMemoryEvaluationExportArchiveStore {
        &self.store
    }

    /// Returns a mutable reference to the archive store.
    ///
    /// Mutating the store directly does not change the registry revision.
    /// Use registry operations when revision tracking is required.
    pub fn store_mut(&mut self) -> &mut InMemoryEvaluationExportArchiveStore {
        &mut self.store
    }

    /// Validates the entry name, revision, and store.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveRegistryError> {
        if self.name.trim().is_empty() {
            return Err(EvaluationExportArchiveRegistryError::EmptyName);
        }

        if self.revision == 0 {
            return Err(EvaluationExportArchiveRegistryError::InvalidRevision);
        }

        self.store.validate()?;
        Ok(())
    }
}

/// Registry of named evaluation export archive stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvaluationExportArchiveRegistry {
    entries: BTreeMap<String, EvaluationExportArchiveRegistryEntry>,
    revision: u64,
}

impl EvaluationExportArchiveRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the registry revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of registered stores.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns an entry by name.
    pub fn get(&self, name: &str) -> Option<&EvaluationExportArchiveRegistryEntry> {
        self.entries.get(name)
    }

    /// Returns a mutable entry by name.
    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut EvaluationExportArchiveRegistryEntry> {
        self.entries.get_mut(name)
    }

    /// Returns entries in deterministic name order.
    pub fn entries(
        &self,
    ) -> impl Iterator<Item = &EvaluationExportArchiveRegistryEntry> {
        self.entries.values()
    }

    /// Registers a new empty archive store.
    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, EvaluationExportArchiveRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(EvaluationExportArchiveRegistryError::EmptyName);
        }

        if self.entries.contains_key(&name) {
            return Err(EvaluationExportArchiveRegistryError::DuplicateName(name));
        }

        let next_revision = self.next_revision()?;

        let entry = EvaluationExportArchiveRegistryEntry {
            name: name.clone(),
            revision: next_revision,
            store: InMemoryEvaluationExportArchiveStore::new(),
        };

        self.entries.insert(name, entry);
        self.revision = next_revision;

        Ok(next_revision)
    }

    /// Replaces an existing archive store.
    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryEvaluationExportArchiveStore,
    ) -> Result<u64, EvaluationExportArchiveRegistryError> {
        if !self.entries.contains_key(name) {
            return Err(EvaluationExportArchiveRegistryError::UnknownName(
                name.to_owned(),
            ));
        }

        store.validate()?;

        let next_revision = self.next_revision()?;

        let entry = self.entries.get_mut(name).expect("entry was checked");
        entry.store = store;
        entry.revision = next_revision;
        self.revision = next_revision;

        Ok(next_revision)
    }

    /// Removes a registered archive store.
    pub fn unregister(
        &mut self,
        name: &str,
    ) -> Result<InMemoryEvaluationExportArchiveStore, EvaluationExportArchiveRegistryError> {
        if !self.entries.contains_key(name) {
            return Err(EvaluationExportArchiveRegistryError::UnknownName(
                name.to_owned(),
            ));
        }

        let next_revision = self.next_revision()?;
        let entry = self.entries.remove(name).expect("entry was checked");
        self.revision = next_revision;

        Ok(entry.store)
    }

    /// Validates all registered entries.
    pub fn validate(&self) -> Result<(), EvaluationExportArchiveRegistryError> {
        for (key, entry) in &self.entries {
            if key != entry.name() {
                return Err(EvaluationExportArchiveRegistryError::KeyMismatch {
                    key: key.clone(),
                    entry_name: entry.name().to_owned(),
                });
            }

            entry.validate()?;
        }

        if self.entries.is_empty() && self.revision != 0 {
            return Err(EvaluationExportArchiveRegistryError::InconsistentRevision);
        }

        if !self.entries.is_empty() && self.revision == 0 {
            return Err(EvaluationExportArchiveRegistryError::InconsistentRevision);
        }

        Ok(())
    }

    fn next_revision(&self) -> Result<u64, EvaluationExportArchiveRegistryError> {
        self.revision
            .checked_add(1)
            .ok_or(EvaluationExportArchiveRegistryError::RevisionOverflow)
    }
}

/// Errors raised by the evaluation export archive registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveRegistryError {
    /// A registry name is empty.
    EmptyName,
    /// A registry name is already in use.
    DuplicateName(String),
    /// A requested registry entry does not exist.
    UnknownName(String),
    /// An entry revision is invalid.
    InvalidRevision,
    /// The registry revision is inconsistent with its entries.
    InconsistentRevision,
    /// A map key differs from its entry name.
    KeyMismatch {
        /// The map key.
        key: String,
        /// The name stored in the entry.
        entry_name: String,
    },
    /// The registry revision cannot be incremented.
    RevisionOverflow,
    /// An archive store failed validation.
    InvalidStore(EvaluationExportArchiveStoreError),
}

impl From<EvaluationExportArchiveStoreError> for EvaluationExportArchiveRegistryError {
    fn from(error: EvaluationExportArchiveStoreError) -> Self {
        Self::InvalidStore(error)
    }
}

impl fmt::Display for EvaluationExportArchiveRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvaluationExportArchiveRegistryError {}
