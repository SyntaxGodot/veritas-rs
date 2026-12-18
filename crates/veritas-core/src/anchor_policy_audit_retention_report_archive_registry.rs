use std::collections::BTreeMap;

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_store::{
    InMemoryRetentionReportArchiveStore,
    RetentionReportArchiveStoreError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredArchiveCollection {
    name: String,
    revision: u64,
    store: InMemoryRetentionReportArchiveStore,
}

impl RegisteredArchiveCollection {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn store(&self) -> &InMemoryRetentionReportArchiveStore {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut InMemoryRetentionReportArchiveStore {
        &mut self.store
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveRegistryError {
    #[error("invalid collection name")]
    InvalidName,

    #[error("collection already registered: {0}")]
    AlreadyRegistered(String),

    #[error("collection not found: {0}")]
    NotFound(String),

    #[error("revision overflow")]
    RevisionOverflow,

    #[error("collection validation failed: {0}")]
    InvalidCollection(String),
}

#[derive(Debug, Default)]
pub struct AnchorPolicyAuditRetentionReportArchiveRegistry {
    collections: BTreeMap<String, RegisteredArchiveCollection>,
}

impl AnchorPolicyAuditRetentionReportArchiveRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
    ) -> Result<u64, RetentionArchiveRegistryError> {
        let name = name.into();

        if name.trim().is_empty() {
            return Err(RetentionArchiveRegistryError::InvalidName);
        }

        if self.collections.contains_key(&name) {
            return Err(
                RetentionArchiveRegistryError::AlreadyRegistered(name),
            );
        }

        let collection = RegisteredArchiveCollection {
            name: name.clone(),
            revision: 1,
            store: InMemoryRetentionReportArchiveStore::new(),
        };

        self.collections.insert(name, collection);
        Ok(1)
    }

    pub fn get(
        &self,
        name: &str,
    ) -> Option<&RegisteredArchiveCollection> {
        self.collections.get(name)
    }

    pub fn get_mut(
        &mut self,
        name: &str,
    ) -> Option<&mut RegisteredArchiveCollection> {
        self.collections.get_mut(name)
    }

    pub fn replace(
        &mut self,
        name: &str,
        store: InMemoryRetentionReportArchiveStore,
    ) -> Result<u64, RetentionArchiveRegistryError> {
        store.validate().map_err(|error: RetentionReportArchiveStoreError| {
            RetentionArchiveRegistryError::InvalidCollection(
                error.to_string(),
            )
        })?;

        let collection = self
            .collections
            .get_mut(name)
            .ok_or_else(|| {
                RetentionArchiveRegistryError::NotFound(name.to_owned())
            })?;

        let next_revision = collection
            .revision
            .checked_add(1)
            .ok_or(RetentionArchiveRegistryError::RevisionOverflow)?;

        collection.store = store;
        collection.revision = next_revision;

        Ok(next_revision)
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Option<RegisteredArchiveCollection> {
        self.collections.remove(name)
    }

    pub fn names(&self) -> Vec<String> {
        self.collections.keys().cloned().collect()
    }

    pub fn entries(&self) -> Vec<&RegisteredArchiveCollection> {
        self.collections.values().collect()
    }

    pub fn len(&self) -> usize {
        self.collections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.collections.is_empty()
    }

    pub fn validate(&self) -> Result<(), RetentionArchiveRegistryError> {
        for (name, collection) in &self.collections {
            if name.trim().is_empty() || collection.name != *name {
                return Err(RetentionArchiveRegistryError::InvalidName);
            }

            if collection.revision == 0 {
                return Err(RetentionArchiveRegistryError::RevisionOverflow);
            }

            collection.store.validate().map_err(|error| {
                RetentionArchiveRegistryError::InvalidCollection(
                    error.to_string(),
                )
            })?;
        }

        Ok(())
    }
}
