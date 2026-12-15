//! Trusted public-key registry for VERITAS archive verification.
//!
//! The registry stores public keys only. Private signing keys must never be
//! stored in this registry or committed to source control.

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

use crate::archive_key_policy::{
    ArchiveKeyPolicy,
    KeyOperation,
};

/// Public-key metadata stored in the registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPublicKey {
    pub key_id: String,
    /// Ed25519 public key encoded as lowercase hexadecimal.
    pub public_key_hex: String,
    pub policy: ArchiveKeyPolicy,
    pub description: Option<String>,
}

impl TrustedPublicKey {
    pub fn new(
        key_id: impl Into<String>,
        public_key: &VerifyingKey,
        policy: ArchiveKeyPolicy,
    ) -> Result<Self, KeyRegistryError> {
        let key_id = key_id.into();

        if key_id != policy.key_id {
            return Err(KeyRegistryError::KeyIdPolicyMismatch);
        }

        policy
            .validate()
            .map_err(|error| KeyRegistryError::InvalidPolicy(error.to_string()))?;

        let record = Self {
            key_id,
            public_key_hex: encode_hex(&public_key.to_bytes()),
            policy,
            description: None,
        };

        record.validate()?;
        Ok(record)
    }

    pub fn with_description(
        mut self,
        description: impl Into<String>,
    ) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn validate(&self) -> Result<(), KeyRegistryError> {
        if self.key_id.trim().is_empty() {
            return Err(KeyRegistryError::EmptyKeyId);
        }

        if self.key_id != self.policy.key_id {
            return Err(KeyRegistryError::KeyIdPolicyMismatch);
        }

        self.policy
            .validate()
            .map_err(|error| KeyRegistryError::InvalidPolicy(error.to_string()))?;

        let bytes = decode_hex(&self.public_key_hex)?;

        if bytes.len() != 32 {
            return Err(KeyRegistryError::InvalidPublicKeyLength(bytes.len()));
        }

        let key_bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeyRegistryError::InvalidPublicKeyLength(0))?;

        VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| KeyRegistryError::InvalidPublicKey)?;

        Ok(())
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, KeyRegistryError> {
        self.validate()?;

        let bytes = decode_hex(&self.public_key_hex)?;
        let key_bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeyRegistryError::InvalidPublicKeyLength(0))?;

        VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| KeyRegistryError::InvalidPublicKey)
    }
}

/// In-memory registry of trusted public keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveKeyRegistry {
    pub registry_version: u32,
    keys: BTreeMap<String, TrustedPublicKey>,
}

impl ArchiveKeyRegistry {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn new() -> Self {
        Self {
            registry_version: Self::CURRENT_VERSION,
            keys: BTreeMap::new(),
        }
    }

    /// Adds a key. Existing identifiers are never silently overwritten.
    pub fn register(
        &mut self,
        key: TrustedPublicKey,
    ) -> Result<(), KeyRegistryError> {
        key.validate()?;

        if self.keys.contains_key(&key.key_id) {
            return Err(KeyRegistryError::DuplicateKeyId(key.key_id));
        }

        self.keys.insert(key.key_id.clone(), key);
        Ok(())
    }

    pub fn get(&self, key_id: &str) -> Option<&TrustedPublicKey> {
        self.keys.get(key_id)
    }

    /// Resolves a key only when its policy permits the requested operation.
    pub fn resolve(
        &self,
        key_id: &str,
        operation: KeyOperation,
        now_unix: u64,
    ) -> Result<VerifyingKey, KeyRegistryError> {
        let record = self
            .keys
            .get(key_id)
            .ok_or_else(|| KeyRegistryError::UnknownKey(key_id.to_string()))?;

        record
            .policy
            .permits(operation, now_unix)
            .map_err(|error| KeyRegistryError::PolicyDenied(error.to_string()))?;

        record.verifying_key()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Validates registry version and all contained records.
    pub fn validate(&self) -> Result<(), KeyRegistryError> {
        if self.registry_version != Self::CURRENT_VERSION {
            return Err(KeyRegistryError::UnsupportedRegistryVersion(
                self.registry_version,
            ));
        }

        for (map_key, record) in &self.keys {
            if map_key != &record.key_id {
                return Err(KeyRegistryError::KeyIdPolicyMismatch);
            }

            record.validate()?;
        }

        Ok(())
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

fn decode_hex(value: &str) -> Result<Vec<u8>, KeyRegistryError> {
    if value.len() % 2 != 0 {
        return Err(KeyRegistryError::InvalidPublicKeyEncoding);
    }

    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let high = hex_value(pair[0])?;
            let low = hex_value(pair[1])?;
            Ok((high << 4) | low)
        })
        .collect()
}

fn hex_value(value: u8) -> Result<u8, KeyRegistryError> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(KeyRegistryError::InvalidPublicKeyEncoding),
    }
}

/// Registry errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRegistryError {
    EmptyKeyId,
    KeyIdPolicyMismatch,
    DuplicateKeyId(String),
    UnknownKey(String),
    InvalidPolicy(String),
    PolicyDenied(String),
    InvalidPublicKeyEncoding,
    InvalidPublicKeyLength(usize),
    InvalidPublicKey,
    UnsupportedRegistryVersion(u32),
}

impl fmt::Display for KeyRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKeyId => formatter.write_str("key identifier is empty"),
            Self::KeyIdPolicyMismatch => {
                formatter.write_str("registry key identifier does not match policy")
            }
            Self::DuplicateKeyId(id) => {
                write!(formatter, "key identifier already registered: {id}")
            }
            Self::UnknownKey(id) => write!(formatter, "unknown public key: {id}"),
            Self::InvalidPolicy(message) => {
                write!(formatter, "invalid key policy: {message}")
            }
            Self::PolicyDenied(message) => {
                write!(formatter, "key policy denied operation: {message}")
            }
            Self::InvalidPublicKeyEncoding => {
                formatter.write_str("public key has invalid hexadecimal encoding")
            }
            Self::InvalidPublicKeyLength(length) => {
                write!(formatter, "invalid Ed25519 public key length: {length}")
            }
            Self::InvalidPublicKey => {
                formatter.write_str("public key is not a valid Ed25519 key")
            }
            Self::UnsupportedRegistryVersion(version) => {
                write!(formatter, "unsupported registry version: {version}")
            }
        }
    }
}

impl std::error::Error for KeyRegistryError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_key_policy::ArchiveKeyPolicy;
    use ed25519_dalek::SigningKey;

    fn fixture() -> (TrustedPublicKey, SigningKey) {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let policy = ArchiveKeyPolicy::new("research-key-001").unwrap();

        let record = TrustedPublicKey::new(
            "research-key-001",
            &signing_key.verifying_key(),
            policy,
        )
        .unwrap();

        (record, signing_key)
    }

    #[test]
    fn registers_and_resolves_public_key() {
        let (record, signing_key) = fixture();
        let mut registry = ArchiveKeyRegistry::new();

        registry.register(record).unwrap();

        let resolved = registry
            .resolve("research-key-001", KeyOperation::Verify, 100)
            .unwrap();

        assert_eq!(
            resolved.to_bytes(),
            signing_key.verifying_key().to_bytes()
        );
    }

    #[test]
    fn rejects_duplicate_key_id() {
        let (record, _) = fixture();
        let mut registry = ArchiveKeyRegistry::new();

        registry.register(record.clone()).unwrap();

        assert_eq!(
            registry.register(record),
            Err(KeyRegistryError::DuplicateKeyId(
                "research-key-001".to_string()
            ))
        );
    }

    #[test]
    fn rejects_unknown_key() {
        let registry = ArchiveKeyRegistry::new();

        assert_eq!(
            registry.resolve("missing", KeyOperation::Verify, 100),
            Err(KeyRegistryError::UnknownKey("missing".to_string()))
        );
    }

    #[test]
    fn rejects_signing_when_policy_disallows_it() {
        let (mut record, _) = fixture();
        record.policy.allow_signing = false;

        let mut registry = ArchiveKeyRegistry::new();
        registry.register(record).unwrap();

        assert!(matches!(
            registry.resolve("research-key-001", KeyOperation::Sign, 100),
            Err(KeyRegistryError::PolicyDenied(_))
        ));
    }

    #[test]
    fn rejects_malformed_public_key() {
        let (mut record, _) = fixture();
        record.public_key_hex = "abcd".to_string();

        assert!(matches!(
            record.validate(),
            Err(KeyRegistryError::InvalidPublicKeyLength(2))
        ));
    }

    #[test]
    fn registry_roundtrips_through_json() {
        let (record, _) = fixture();
        let mut registry = ArchiveKeyRegistry::new();

        registry.register(record).unwrap();

        let json = serde_json::to_string(&registry).unwrap();
        let restored: ArchiveKeyRegistry =
            serde_json::from_str(&json).unwrap();

        restored.validate().unwrap();
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn empty_registry_is_valid() {
        let registry = ArchiveKeyRegistry::new();

        assert!(registry.is_empty());
        assert!(registry.validate().is_ok());
    }
}
