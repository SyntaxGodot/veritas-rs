//! Coordinated trusted-key management and atomic rotation.

use crate::{
    KeyRotationError,
    KeyRotationLog,
    TrustedKeyError,
    TrustedKeyRegistry,
};

/// Errors produced by key-management operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyManagementError {
    /// The previous key cannot be used.
    InvalidPreviousKey(TrustedKeyError),

    /// The replacement key cannot be used.
    InvalidReplacementKey(TrustedKeyError),

    /// The rotation operation failed.
    RotationFailed(KeyRotationError),

    /// The effective time precedes key registration.
    InvalidEffectiveTime,
}

/// Coordinates trusted-key registration, rotation, and revocation.
#[derive(Debug, Clone)]
pub struct KeyManagementService {
    registry: TrustedKeyRegistry,
    rotation_log: KeyRotationLog,
}

impl KeyManagementService {
    /// Creates a key-management service from existing state.
    #[must_use]
    pub fn new(
        registry: TrustedKeyRegistry,
        rotation_log: KeyRotationLog,
    ) -> Self {
        Self {
            registry,
            rotation_log,
        }
    }

    /// Returns a read-only reference to the trusted-key registry.
    #[must_use]
    pub fn registry(&self) -> &TrustedKeyRegistry {
        &self.registry
    }

    /// Returns a read-only reference to the rotation history.
    #[must_use]
    pub fn rotation_log(&self) -> &KeyRotationLog {
        &self.rotation_log
    }

    /// Registers a new public key.
    pub fn register_key(
        &mut self,
        signer_id: impl Into<String>,
        public_key: [u8; 32],
        registered_at_ms: u64,
    ) -> Result<(), TrustedKeyError> {
        self.registry.register(
            signer_id,
            public_key,
            registered_at_ms,
        )
    }

    /// Rotates an active key and revokes the previous key atomically.
    ///
    /// Both changes are first applied to cloned state. The service
    /// replaces its current state only when both operations succeed.
    pub fn rotate_key(
        &mut self,
        previous_signer_id: &str,
        replacement_signer_id: &str,
        effective_at_ms: u64,
        reason: &str,
    ) -> Result<(), KeyManagementError> {
        let previous = self.registry
            .get_record(previous_signer_id)
            .ok_or(KeyManagementError::InvalidPreviousKey(
                TrustedKeyError::UnknownSigner,
            ))?;

        if previous.status != crate::TrustedKeyStatus::Active {
            return Err(KeyManagementError::InvalidPreviousKey(
                TrustedKeyError::RevokedKey,
            ));
        }

        let replacement = self.registry
            .get_record(replacement_signer_id)
            .ok_or(KeyManagementError::InvalidReplacementKey(
                TrustedKeyError::UnknownSigner,
            ))?;

        if replacement.status != crate::TrustedKeyStatus::Active {
            return Err(KeyManagementError::InvalidReplacementKey(
                TrustedKeyError::RevokedKey,
            ));
        }

        if effective_at_ms < previous.registered_at_ms
            || effective_at_ms < replacement.registered_at_ms
        {
            return Err(KeyManagementError::InvalidEffectiveTime);
        }

        let mut next_registry = self.registry.clone();
        let mut next_log = self.rotation_log.clone();

        next_log
            .record_rotation(
                &next_registry,
                previous_signer_id,
                replacement_signer_id,
                effective_at_ms,
                reason,
            )
            .map_err(KeyManagementError::RotationFailed)?;

        next_registry
            .revoke(previous_signer_id, effective_at_ms)
            .map_err(|error| {
                KeyManagementError::InvalidPreviousKey(error)
            })?;

        next_registry
            .validate()
            .map_err(KeyManagementError::InvalidPreviousKey)?;

        next_log
            .validate()
            .map_err(KeyManagementError::RotationFailed)?;

        self.registry = next_registry;
        self.rotation_log = next_log;

        Ok(())
    }
}
