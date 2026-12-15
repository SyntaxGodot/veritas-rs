//! Security policy for VERITAS archive signing keys.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Lifecycle state of a signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Active,
    Inactive,
    Revoked,
    Compromised,
}

/// Operation permitted by a key policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOperation {
    Sign,
    Verify,
}

/// Policy governing a single archive signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveKeyPolicy {
    pub key_id: String,
    pub status: KeyStatus,
    pub allow_signing: bool,
    pub allow_verification: bool,
    /// Unix timestamp in seconds. None means no configured expiration.
    pub expires_at: Option<u64>,
    /// Unix timestamp in seconds. None means no configured activation delay.
    pub not_before: Option<u64>,
    pub policy_version: u32,
}

impl ArchiveKeyPolicy {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn new(key_id: impl Into<String>) -> Result<Self, KeyPolicyError> {
        let policy = Self {
            key_id: key_id.into(),
            status: KeyStatus::Active,
            allow_signing: true,
            allow_verification: true,
            expires_at: None,
            not_before: None,
            policy_version: Self::CURRENT_VERSION,
        };

        policy.validate()?;
        Ok(policy)
    }

    /// Validates the internal consistency of the policy.
    pub fn validate(&self) -> Result<(), KeyPolicyError> {
        if self.key_id.trim().is_empty() {
            return Err(KeyPolicyError::EmptyKeyId);
        }

        if self.policy_version != Self::CURRENT_VERSION {
            return Err(KeyPolicyError::UnsupportedVersion(self.policy_version));
        }

        if let (Some(start), Some(end)) = (self.not_before, self.expires_at) {
            if end <= start {
                return Err(KeyPolicyError::InvalidValidityWindow);
            }
        }

        if self.status == KeyStatus::Revoked
            || self.status == KeyStatus::Compromised
        {
            if self.allow_signing || self.allow_verification {
                return Err(KeyPolicyError::DisabledKeyHasPermissions);
            }
        }

        Ok(())
    }

    /// Evaluates whether an operation is allowed at the supplied Unix time.
    pub fn permits(
        &self,
        operation: KeyOperation,
        now_unix: u64,
    ) -> Result<(), KeyPolicyError> {
        self.validate()?;

        match self.status {
            KeyStatus::Revoked => return Err(KeyPolicyError::KeyRevoked),
            KeyStatus::Compromised => return Err(KeyPolicyError::KeyCompromised),
            KeyStatus::Inactive => return Err(KeyPolicyError::KeyInactive),
            KeyStatus::Active => {}
        }

        if let Some(not_before) = self.not_before {
            if now_unix < not_before {
                return Err(KeyPolicyError::KeyNotYetValid);
            }
        }

        if let Some(expires_at) = self.expires_at {
            if now_unix >= expires_at {
                return Err(KeyPolicyError::KeyExpired);
            }
        }

        let permitted = match operation {
            KeyOperation::Sign => self.allow_signing,
            KeyOperation::Verify => self.allow_verification,
        };

        if !permitted {
            return Err(KeyPolicyError::OperationNotPermitted(operation));
        }

        Ok(())
    }

    /// Revokes the key and disables all operations.
    pub fn revoke(&mut self) {
        self.status = KeyStatus::Revoked;
        self.allow_signing = false;
        self.allow_verification = false;
    }

    /// Marks the key as compromised and disables all operations.
    pub fn mark_compromised(&mut self) {
        self.status = KeyStatus::Compromised;
        self.allow_signing = false;
        self.allow_verification = false;
    }
}

/// Key policy evaluation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyPolicyError {
    EmptyKeyId,
    UnsupportedVersion(u32),
    InvalidValidityWindow,
    DisabledKeyHasPermissions,
    KeyRevoked,
    KeyCompromised,
    KeyInactive,
    KeyNotYetValid,
    KeyExpired,
    OperationNotPermitted(KeyOperation),
}

impl fmt::Display for KeyPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKeyId => formatter.write_str("key identifier is empty"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported key policy version: {version}")
            }
            Self::InvalidValidityWindow => {
                formatter.write_str("key expiration must follow activation time")
            }
            Self::DisabledKeyHasPermissions => {
                formatter.write_str("revoked or compromised keys cannot have permissions")
            }
            Self::KeyRevoked => formatter.write_str("key has been revoked"),
            Self::KeyCompromised => formatter.write_str("key has been marked compromised"),
            Self::KeyInactive => formatter.write_str("key is inactive"),
            Self::KeyNotYetValid => formatter.write_str("key is not yet valid"),
            Self::KeyExpired => formatter.write_str("key has expired"),
            Self::OperationNotPermitted(operation) => {
                write!(formatter, "operation {operation:?} is not permitted")
            }
        }
    }
}

impl std::error::Error for KeyPolicyError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_key_allows_signing_and_verification() {
        let policy = ArchiveKeyPolicy::new("key-001").unwrap();

        assert!(policy.permits(KeyOperation::Sign, 100).is_ok());
        assert!(policy.permits(KeyOperation::Verify, 100).is_ok());
    }

    #[test]
    fn inactive_key_is_rejected() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.status = KeyStatus::Inactive;

        assert_eq!(
            policy.permits(KeyOperation::Sign, 100),
            Err(KeyPolicyError::KeyInactive)
        );
    }

    #[test]
    fn expired_key_is_rejected() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.expires_at = Some(100);

        assert_eq!(
            policy.permits(KeyOperation::Verify, 100),
            Err(KeyPolicyError::KeyExpired)
        );
    }

    #[test]
    fn future_key_is_rejected() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.not_before = Some(200);

        assert_eq!(
            policy.permits(KeyOperation::Sign, 100),
            Err(KeyPolicyError::KeyNotYetValid)
        );
    }

    #[test]
    fn signing_can_be_disabled_without_disabling_verification() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.allow_signing = false;

        assert_eq!(
            policy.permits(KeyOperation::Sign, 100),
            Err(KeyPolicyError::OperationNotPermitted(KeyOperation::Sign))
        );

        assert!(policy.permits(KeyOperation::Verify, 100).is_ok());
    }

    #[test]
    fn revocation_disables_all_permissions() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.revoke();

        assert_eq!(
            policy.permits(KeyOperation::Sign, 100),
            Err(KeyPolicyError::KeyRevoked)
        );

        assert_eq!(
            policy.permits(KeyOperation::Verify, 100),
            Err(KeyPolicyError::KeyRevoked)
        );
    }

    #[test]
    fn compromised_key_is_rejected() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.mark_compromised();

        assert_eq!(
            policy.permits(KeyOperation::Verify, 100),
            Err(KeyPolicyError::KeyCompromised)
        );
    }

    #[test]
    fn rejects_invalid_validity_window() {
        let mut policy = ArchiveKeyPolicy::new("key-001").unwrap();
        policy.not_before = Some(200);
        policy.expires_at = Some(100);

        assert_eq!(
            policy.validate(),
            Err(KeyPolicyError::InvalidValidityWindow)
        );
    }

    #[test]
    fn policy_roundtrips_through_json() {
        let policy = ArchiveKeyPolicy::new("key-001").unwrap();

        let json = serde_json::to_string(&policy).unwrap();
        let restored: ArchiveKeyPolicy = serde_json::from_str(&json).unwrap();

        assert_eq!(policy, restored);
    }
}
