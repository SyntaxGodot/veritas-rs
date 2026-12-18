use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::anchor_policy::{AnchorPolicy, AnchorPolicyRejection};

pub const ANCHOR_POLICY_REGISTRY_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredAnchorPolicy {
    name: String,
    description: String,
    policy: AnchorPolicy,
    revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicyRegistry {
    version: u32,
    policies: BTreeMap<String, RegisteredAnchorPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorPolicyRegistryError {
    UnsupportedVersion(u32),
    InvalidName,
    InvalidDescription,
    InvalidPolicy(AnchorPolicyRejection),
    AlreadyExists(String),
    NotFound(String),
    RevisionOverflow(String),
}

impl std::fmt::Display for AnchorPolicyRegistryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported policy registry version: {version}")
            }
            Self::InvalidName => {
                write!(formatter, "policy name cannot be empty")
            }
            Self::InvalidDescription => {
                write!(formatter, "policy description cannot be empty")
            }
            Self::InvalidPolicy(error) => {
                write!(formatter, "invalid policy: {error}")
            }
            Self::AlreadyExists(name) => {
                write!(formatter, "policy already exists: {name}")
            }
            Self::NotFound(name) => {
                write!(formatter, "policy not found: {name}")
            }
            Self::RevisionOverflow(name) => {
                write!(formatter, "policy revision overflow: {name}")
            }
        }
    }
}

impl std::error::Error for AnchorPolicyRegistryError {}

impl RegisteredAnchorPolicy {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        policy: AnchorPolicy,
    ) -> Result<Self, AnchorPolicyRegistryError> {
        let name = name.into();
        let description = description.into();

        if name.trim().is_empty() {
            return Err(AnchorPolicyRegistryError::InvalidName);
        }

        if description.trim().is_empty() {
            return Err(AnchorPolicyRegistryError::InvalidDescription);
        }

        policy
            .validate()
            .map_err(AnchorPolicyRegistryError::InvalidPolicy)?;

        Ok(Self {
            name,
            description,
            policy,
            revision: 1,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn policy(&self) -> &AnchorPolicy {
        &self.policy
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
}

impl Default for AnchorPolicyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AnchorPolicyRegistry {
    pub fn new() -> Self {
        Self {
            version: ANCHOR_POLICY_REGISTRY_VERSION,
            policies: BTreeMap::new(),
        }
    }

    pub fn register(
        &mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        policy: AnchorPolicy,
    ) -> Result<(), AnchorPolicyRegistryError> {
        let registered =
            RegisteredAnchorPolicy::new(name, description, policy)?;

        let key = registered.name.clone();

        if self.policies.contains_key(&key) {
            return Err(AnchorPolicyRegistryError::AlreadyExists(key));
        }

        self.policies.insert(key, registered);

        Ok(())
    }

    pub fn replace(
        &mut self,
        name: &str,
        description: impl Into<String>,
        policy: AnchorPolicy,
    ) -> Result<u64, AnchorPolicyRegistryError> {
        let current = self
            .policies
            .get(name)
            .ok_or_else(|| {
                AnchorPolicyRegistryError::NotFound(name.to_owned())
            })?;

        let revision = current
            .revision
            .checked_add(1)
            .ok_or_else(|| {
                AnchorPolicyRegistryError::RevisionOverflow(name.to_owned())
            })?;

        let description = description.into();

        if description.trim().is_empty() {
            return Err(AnchorPolicyRegistryError::InvalidDescription);
        }

        policy
            .validate()
            .map_err(AnchorPolicyRegistryError::InvalidPolicy)?;

        let replacement = RegisteredAnchorPolicy {
            name: name.to_owned(),
            description,
            policy,
            revision,
        };

        self.policies.insert(name.to_owned(), replacement);

        Ok(revision)
    }

    pub fn get(
        &self,
        name: &str,
    ) -> Result<&RegisteredAnchorPolicy, AnchorPolicyRegistryError> {
        self.policies
            .get(name)
            .ok_or_else(|| {
                AnchorPolicyRegistryError::NotFound(name.to_owned())
            })
    }

    pub fn get_policy(
        &self,
        name: &str,
    ) -> Result<&AnchorPolicy, AnchorPolicyRegistryError> {
        Ok(self.get(name)?.policy())
    }

    pub fn remove(
        &mut self,
        name: &str,
    ) -> Result<RegisteredAnchorPolicy, AnchorPolicyRegistryError> {
        self.policies
            .remove(name)
            .ok_or_else(|| {
                AnchorPolicyRegistryError::NotFound(name.to_owned())
            })
    }

    pub fn contains(&self, name: &str) -> bool {
        self.policies.contains_key(name)
    }

    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.policies.keys().map(String::as_str)
    }

    pub fn validate(&self) -> Result<(), AnchorPolicyRegistryError> {
        if self.version != ANCHOR_POLICY_REGISTRY_VERSION {
            return Err(
                AnchorPolicyRegistryError::UnsupportedVersion(self.version)
            );
        }

        for (key, registered) in &self.policies {
            if key.trim().is_empty() || key != registered.name() {
                return Err(AnchorPolicyRegistryError::InvalidName);
            }

            if registered.description().trim().is_empty() {
                return Err(AnchorPolicyRegistryError::InvalidDescription);
            }

            registered
                .policy()
                .validate()
                .map_err(AnchorPolicyRegistryError::InvalidPolicy)?;
        }

        Ok(())
    }

    pub fn version(&self) -> u32 {
        self.version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_empty_registry() {
        let registry = AnchorPolicyRegistry::new();

        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.version(), 1);
    }

    #[test]
    fn registers_policy() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "production",
                "Production anchoring policy",
                AnchorPolicy::strict(),
            )
            .unwrap();

        assert!(registry.contains("production"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn rejects_duplicate_registration() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "production",
                "Production policy",
                AnchorPolicy::strict(),
            )
            .unwrap();

        let result = registry.register(
            "production",
            "Duplicate policy",
            AnchorPolicy::permissive(),
        );

        assert!(matches!(
            result,
            Err(AnchorPolicyRegistryError::AlreadyExists(_))
        ));
    }

    #[test]
    fn retrieves_registered_policy() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "research",
                "Research policy",
                AnchorPolicy::permissive(),
            )
            .unwrap();

        assert_eq!(
            registry.get("research").unwrap().name(),
            "research"
        );
    }

    #[test]
    fn removes_registered_policy() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "temporary",
                "Temporary policy",
                AnchorPolicy::strict(),
            )
            .unwrap();

        let removed = registry.remove("temporary").unwrap();

        assert_eq!(removed.name(), "temporary");
        assert!(!registry.contains("temporary"));
    }

    #[test]
    fn replacement_increments_revision() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "production",
                "Initial policy",
                AnchorPolicy::strict(),
            )
            .unwrap();

        let revision = registry
            .replace(
                "production",
                "Updated policy",
                AnchorPolicy::permissive(),
            )
            .unwrap();

        assert_eq!(revision, 2);
        assert_eq!(
            registry.get("production").unwrap().revision(),
            2
        );
    }

    #[test]
    fn rejects_empty_names() {
        let mut registry = AnchorPolicyRegistry::new();

        let result = registry.register(
            " ",
            "Description",
            AnchorPolicy::strict(),
        );

        assert!(matches!(
            result,
            Err(AnchorPolicyRegistryError::InvalidName)
        ));
    }

    #[test]
    fn rejects_empty_descriptions() {
        let mut registry = AnchorPolicyRegistry::new();

        let result = registry.register(
            "production",
            " ",
            AnchorPolicy::strict(),
        );

        assert!(matches!(
            result,
            Err(AnchorPolicyRegistryError::InvalidDescription)
        ));
    }

    #[test]
    fn lists_policy_names_in_sorted_order() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register("zeta", "Zeta policy", AnchorPolicy::strict())
            .unwrap();

        registry
            .register("alpha", "Alpha policy", AnchorPolicy::strict())
            .unwrap();

        let names: Vec<&str> = registry.names().collect();

        assert_eq!(names, vec!["alpha", "zeta"]);
    }

    #[test]
    fn validates_registry() {
        let mut registry = AnchorPolicyRegistry::new();

        registry
            .register(
                "production",
                "Production policy",
                AnchorPolicy::strict(),
            )
            .unwrap();

        assert!(registry.validate().is_ok());
    }

    #[test]
    fn rejects_unknown_policy() {
        let registry = AnchorPolicyRegistry::new();

        let result = registry.get("missing");

        assert!(matches!(
            result,
            Err(AnchorPolicyRegistryError::NotFound(_))
        ));
    }
}
