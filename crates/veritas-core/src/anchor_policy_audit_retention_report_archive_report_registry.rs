use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_store::{
    InMemoryRetentionArchiveEvaluationReportStore,
    RetentionArchiveEvaluationReportStore,
    RetentionArchiveEvaluationReportStoreError,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportRegistryError {
    #[error("registry name cannot be empty")]
    EmptyName,

    #[error("registry entry already exists: {0}")]
    AlreadyRegistered(String),

    #[error("registry entry not found: {0}")]
    NotFound(String),

    #[error("revision counter overflow")]
    RevisionOverflow,

    #[error("stored report collection is invalid: {0}")]
    InvalidStore(String),
}

impl From<RetentionArchiveEvaluationReportStoreError>
    for RetentionArchiveEvaluationReportRegistryError
{
    fn from(error: RetentionArchiveEvaluationReportStoreError) -> Self {
        Self::InvalidStore(error.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct RegisteredRetentionArchiveEvaluationReportStore {
    name: String,
    revision: u64,
    store: InMemoryRetentionArchiveEvaluationReportStore,
}

impl RegisteredRetentionArchiveEvaluationReportStore {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn store(&self) -> &InMemoryRetentionArchiveEvaluationReportStore {
        &self.store
    }

    pub fn store_mut(
        &mut self,
    ) -> &mut InMemoryRetentionArchiveEvaluationReportStore {
        &mut self.store
    }
}

#[derive(Debug, Clone, Default)]
pub struct RetentionArchiveEvaluationReportRegistry {
    entries: BTreeMap<
        String,
        RegisteredRetentionArchiveEvaluationReportStore,
    >,
}

impl RetentionArchiveEvaluationReportRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveEvaluationReportRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(
                RetentionArchiveEvaluationReportRegistryError::EmptyName,
            );
        }

        if self.entries.contains_key(&name) {
            return Err(
                RetentionArchiveEvaluationReportRegistryError::AlreadyRegistered(
                    name,
                ),
            );
        }

        let entry = RegisteredRetentionArchiveEvaluationReportStore {
            name: name.clone(),
            revision: 1,
            store: InMemoryRetentionArchiveEvaluationReportStore::new(),
        };

        self.entries.insert(name, entry);
        Ok(1)
    }

    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredRetentionArchiveEvaluationReportStore> {
        self.entries.get(name)
    }

    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredRetentionArchiveEvaluationReportStore> {
        self.entries.get_mut(name)
    }

    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionArchiveEvaluationReportStore,
    ) -> Result<u64, RetentionArchiveEvaluationReportRegistryError> {
        store.validate()?;

        let entry = self.entries.get_mut(name).ok_or_else(|| {
            RetentionArchiveEvaluationReportRegistryError::NotFound(
                name.to_owned(),
            )
        })?;

        let next_revision = entry
            .revision
            .checked_add(1)
            .ok_or(
                RetentionArchiveEvaluationReportRegistryError::RevisionOverflow,
            )?;

        entry.store = store;
        entry.revision = next_revision;

        Ok(next_revision)
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Result<
        RegisteredRetentionArchiveEvaluationReportStore,
        RetentionArchiveEvaluationReportRegistryError,
    > {
        self.entries.remove(name).ok_or_else(|| {
            RetentionArchiveEvaluationReportRegistryError::NotFound(
                name.to_owned(),
            )
        })
    }

    pub fn names(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    pub fn entries(
        &self,
    ) -> impl Iterator<
        Item = (
            &str,
            &RegisteredRetentionArchiveEvaluationReportStore,
        ),
    > {
        self.entries
            .iter()
            .map(|(name, entry)| (name.as_str(), entry))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportRegistryError> {
        for (name, entry) in &self.entries {
            if name.trim().is_empty() || entry.name != *name {
                return Err(
                    RetentionArchiveEvaluationReportRegistryError::EmptyName,
                );
            }

            if entry.revision == 0 {
                return Err(
                    RetentionArchiveEvaluationReportRegistryError::RevisionOverflow,
                );
            }

            entry.store.validate()?;
        }

        Ok(())
    }
}
