//! Registry and lifecycle management for trusted signing keys.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Current trusted-key registry schema version.
pub const TRUSTED_KEY_SCHEMA_VERSION: u32 = 1;

/// Lifecycle status of a registered public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustedKeyStatus {
    /// The key is trusted and may verify signatures.
    Active,

    /// The key has been revoked and must no longer be trusted.
    Revoked,
}

/// Public metadata associated with a trusted signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyRecord {
    /// Stable signer identifier.
    pub signer_id: String,

    /// Ed25519 public key bytes.
    pub public_key: [u8; 32],

    /// Current lifecycle status.
    pub status: TrustedKeyStatus,

    /// Caller-supplied registration timestamp in Unix milliseconds.
    pub registered_at_ms: u64,

    /// Optional caller-supplied revocation timestamp in Unix milliseconds.
    pub revoked_at_ms: Option<u64>,
}

/// Errors produced by trusted-key registry operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedKeyError {
    /// The signer identifier is empty.
    EmptySignerId,

    /// A key with this identifier already exists.
    DuplicateSignerId,

    /// No key exists for the requested identifier.
    UnknownSigner,

    /// The requested key is revoked.
    RevokedKey,

    /// A record contains inconsistent metadata.
    InvalidRecord,
}

/// Registry of trusted Ed25519 public keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedKeyRegistry {
    /// Registry schema version.
    pub schema_version: u32,

    /// Registered keys indexed by signer identifier.
    records: BTreeMap<String, TrustedKeyRecord>,
}

impl TrustedKeyRegistry {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: TRUSTED_KEY_SCHEMA_VERSION,
            records: BTreeMap::new(),
        }
    }

    /// Registers a new public key.
    ///
    /// The caller must authenticate the public key independently
    /// before registering it as trusted.
    pub fn register(
        &mut self,
        signer_id: impl Into<String>,
        public_key: [u8; 32],
        registered_at_ms: u64,
    ) -> Result<(), TrustedKeyError> {
        let signer_id = signer_id.into();

        if signer_id.trim().is_empty() {
            return Err(TrustedKeyError::EmptySignerId);
        }

        if self.records.contains_key(&signer_id) {
            return Err(TrustedKeyError::DuplicateSignerId);
        }

        self.records.insert(
            signer_id.clone(),
            TrustedKeyRecord {
                signer_id,
                public_key,
                status: TrustedKeyStatus::Active,
                registered_at_ms,
                revoked_at_ms: None,
            },
        );

        Ok(())
    }

    /// Revokes a registered key.
    pub fn revoke(
        &mut self,
        signer_id: &str,
        revoked_at_ms: u64,
    ) -> Result<(), TrustedKeyError> {
        let record = self.records
            .get_mut(signer_id)
            .ok_or(TrustedKeyError::UnknownSigner)?;

        if record.status == TrustedKeyStatus::Revoked {
            return Err(TrustedKeyError::RevokedKey);
        }

        if revoked_at_ms < record.registered_at_ms {
            return Err(TrustedKeyError::InvalidRecord);
        }

        record.status = TrustedKeyStatus::Revoked;
        record.revoked_at_ms = Some(revoked_at_ms);

        Ok(())
    }

    /// Returns an active public key.
    ///
    /// Revoked keys are deliberately unavailable through this method.
    pub fn get_active_key(
        &self,
        signer_id: &str,
    ) -> Result<&[u8; 32], TrustedKeyError> {
        let record = self.records
            .get(signer_id)
            .ok_or(TrustedKeyError::UnknownSigner)?;

        if record.status != TrustedKeyStatus::Active {
            return Err(TrustedKeyError::RevokedKey);
        }

        Ok(&record.public_key)
    }

    /// Returns public metadata for a registered key.
    #[must_use]
    pub fn get_record(&self, signer_id: &str) -> Option<&TrustedKeyRecord> {
        self.records.get(signer_id)
    }

    /// Returns the number of registered keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Validates registry schema and record consistency.
    pub fn validate(&self) -> Result<(), TrustedKeyError> {
        if self.schema_version != TRUSTED_KEY_SCHEMA_VERSION {
            return Err(TrustedKeyError::InvalidRecord);
        }

        for (key, record) in &self.records {
            if key.trim().is_empty()
                || key != &record.signer_id
            {
                return Err(TrustedKeyError::InvalidRecord);
            }

            match (record.status, record.revoked_at_ms) {
                (TrustedKeyStatus::Active, None) => {}
                (TrustedKeyStatus::Revoked, Some(timestamp))
                    if timestamp >= record.registered_at_ms => {}
                _ => return Err(TrustedKeyError::InvalidRecord),
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_and_retrieves_active_key() {
        let mut registry = TrustedKeyRegistry::new();
        let public_key = [42_u8; 32];

        registry
            .register("research-key", public_key, 100)
            .expect("registration");

        assert_eq!(
            registry.get_active_key("research-key"),
            Ok(&public_key)
        );
    }

    #[test]
    fn rejects_duplicate_identifier() {
        let mut registry = TrustedKeyRegistry::new();

        registry
            .register("research-key", [1_u8; 32], 100)
            .expect("first registration");

        assert_eq!(
            registry.register("research-key", [2_u8; 32], 101),
            Err(TrustedKeyError::DuplicateSignerId)
        );
    }

    #[test]
    fn revoked_key_is_not_retrievable_as_active() {
        let mut registry = TrustedKeyRegistry::new();

        registry
            .register("research-key", [3_u8; 32], 100)
            .expect("registration");

        registry
            .revoke("research-key", 200)
            .expect("revocation");

        assert_eq!(
            registry.get_active_key("research-key"),
            Err(TrustedKeyError::RevokedKey)
        );
    }

    #[test]
    fn rejects_revocation_before_registration() {
        let mut registry = TrustedKeyRegistry::new();

        registry
            .register("research-key", [4_u8; 32], 100)
            .expect("registration");

        assert_eq!(
            registry.revoke("research-key", 99),
            Err(TrustedKeyError::InvalidRecord)
        );
    }

    #[test]
    fn validates_registry_after_revocation() {
        let mut registry = TrustedKeyRegistry::new();

        registry
            .register("research-key", [5_u8; 32], 100)
            .expect("registration");

        registry
            .revoke("research-key", 150)
            .expect("revocation");

        assert!(registry.validate().is_ok());
    }
}
