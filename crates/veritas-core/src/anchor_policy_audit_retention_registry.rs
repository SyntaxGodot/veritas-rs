use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention::AnchorPolicyAuditRetentionPolicy;

pub const RETENTION_REGISTRY_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredRetentionPolicy {
    name: String,
    revision: u64,
    policy: AnchorPolicyAuditRetentionPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyAuditRetentionRegistry {
    version: u32,
    policies: BTreeMap<String, RegisteredRetentionPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetentionRegistryError {
    #[error("unsupported registry version: {0}")]
    UnsupportedVersion(u32),

    #[error("policy name cannot be empty")]
    EmptyName,

    #[error("policy name is too long")]
    NameTooLong,

    #[error("policy already exists: {0}")]
    DuplicatePolicy(String),

    #[error("policy does not exist: {0}")]
    PolicyNotFound(String),

    #[error("policy revision overflow")]
    RevisionOverflow,

    #[error("registered policy revision must be greater than zero")]
    InvalidRevision,

    #[error("registered policy name does not match its registry key")]
    NameMismatch,

    #[error("retention policy is invalid: {0}")]
    InvalidPolicy(String),
}

impl RegisteredRetentionPolicy {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn policy(&self) -> &AnchorPolicyAuditRetentionPolicy {
        &self.policy
    }

    pub fn validate(&self) -> Result<(), RetentionRegistryError> {
        validate_name(&self.name)?;

        if self.revision == 0 {
            return Err(RetentionRegistryError::InvalidRevision);
        }

        self.policy
            .validate()
            .map_err(|error| RetentionRegistryError::InvalidPolicy(
                error.to_string(),
            ))
    }
}

impl Default for AnchorPolicyAuditRetentionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AnchorPolicyAuditRetentionRegistry {
    pub fn new() -> Self {
        Self {
            version: RETENTION_REGISTRY_VERSION,
            policies: BTreeMap::new(),
        }
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
        policy: AnchorPolicyAuditRetentionPolicy,
    ) -> Result<&RegisteredRetentionPolicy, RetentionRegistryError> {
        let name = name.into();
        validate_name(&name)?;

        if self.policies.contains_key(&name) {
            return Err(RetentionRegistryError::DuplicatePolicy(name));
        }

        policy
            .validate()
            .map_err(|error| RetentionRegistryError::InvalidPolicy(
                error.to_string(),
            ))?;

        let entry = RegisteredRetentionPolicy {
            name: name.clone(),
            revision: 1,
            policy,
        };

        self.policies.insert(name.clone(), entry);

        self.policies
            .get(&name)
            .ok_or(RetentionRegistryError::PolicyNotFound(name))
    }

    pub fn get(
        &self,
        name: &str,
    ) -> Result<&RegisteredRetentionPolicy, RetentionRegistryError> {
        self.policies
            .get(name)
            .ok_or_else(|| RetentionRegistryError::PolicyNotFound(
                name.to_owned(),
            ))
    }

    pub fn get_policy(
        &self,
        name: &str,
    ) -> Result<&AnchorPolicyAuditRetentionPolicy, RetentionRegistryError> {
        Ok(self.get(name)?.policy())
    }

    pub fn replace(
        &mut self,
        name: &str,
        policy: AnchorPolicyAuditRetentionPolicy,
    ) -> Result<&RegisteredRetentionPolicy, RetentionRegistryError> {
        policy
            .validate()
            .map_err(|error| RetentionRegistryError::InvalidPolicy(
                error.to_string(),
            ))?;

        let current = self.get(name)?;
        let next_revision = current
            .revision()
            .checked_add(1)
            .ok_or(RetentionRegistryError::RevisionOverflow)?;

        let entry = RegisteredRetentionPolicy {
            name: name.to_owned(),
            revision: next_revision,
            policy,
        };

        self.policies.insert(name.to_owned(), entry);

        self.get(name)
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Result<RegisteredRetentionPolicy, RetentionRegistryError> {
        self.policies
            .remove(name)
            .ok_or_else(|| RetentionRegistryError::PolicyNotFound(
                name.to_owned(),
            ))
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.policies.keys().map(String::as_str)
    }

    pub fn entries(
        &self,
    ) -> impl Iterator<Item = &RegisteredRetentionPolicy> {
        self.policies.values()
    }

    pub fn validate(&self) -> Result<(), RetentionRegistryError> {
        if self.version != RETENTION_REGISTRY_VERSION {
            return Err(
                RetentionRegistryError::UnsupportedVersion(self.version),
            );
        }

        for (key, entry) in &self.policies {
            if key != entry.name() {
                return Err(RetentionRegistryError::NameMismatch);
            }

            entry.validate()?;
        }

        Ok(())
    }
}

fn validate_name(name: &str) -> Result<(), RetentionRegistryError> {
    if name.trim().is_empty() {
        return Err(RetentionRegistryError::EmptyName);
    }

    if name.len() > 128 {
        return Err(RetentionRegistryError::NameTooLong);
    }

    Ok(())
}
