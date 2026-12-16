use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-ENVIRONMENT-SNAPSHOT-V1\0";

const MAX_ENTRIES: usize = 256;
const MAX_KEY_LENGTH: usize = 128;
const MAX_VALUE_LENGTH: usize = 1024;
const MAX_TOTAL_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSnapshotInput {
    pub operating_system: String,
    pub architecture: String,
    pub application_version: String,
    pub compiler_version: Option<String>,
    pub runtime_version: Option<String>,
    pub hardware_identifier: Option<String>,
    pub environment_variables: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub schema_version: u32,
    pub operating_system: String,
    pub architecture: String,
    pub application_version: String,
    pub compiler_version: Option<String>,
    pub runtime_version: Option<String>,
    pub hardware_identifier: Option<String>,
    pub environment_variables: BTreeMap<String, String>,
    pub snapshot_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvironmentSnapshotError {
    #[error("required environment field is invalid")]
    InvalidRequiredField,

    #[error("environment entry count exceeds the configured limit")]
    TooManyEntries,

    #[error("environment variable key is invalid")]
    InvalidKey,

    #[error("environment variable value is too long")]
    ValueTooLarge,

    #[error("environment snapshot exceeds the maximum serialized size")]
    SnapshotTooLarge,

    #[error("environment snapshot digest does not match its contents")]
    DigestMismatch,

    #[error("environment snapshot schema version is unsupported")]
    UnsupportedVersion,
}

impl EnvironmentSnapshotInput {
    pub fn validate(
        &self,
    ) -> Result<(), EnvironmentSnapshotError> {
        if self.operating_system.trim().is_empty()
            || self.architecture.trim().is_empty()
            || self.application_version.trim().is_empty()
        {
            return Err(
                EnvironmentSnapshotError::InvalidRequiredField,
            );
        }

        if self.environment_variables.len() > MAX_ENTRIES {
            return Err(EnvironmentSnapshotError::TooManyEntries);
        }

        let mut total_size = 0usize;

        for (key, value) in &self.environment_variables {
            if key.is_empty()
                || key.len() > MAX_KEY_LENGTH
                || !key.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || byte == b'_'
                })
            {
                return Err(EnvironmentSnapshotError::InvalidKey);
            }

            if value.len() > MAX_VALUE_LENGTH {
                return Err(EnvironmentSnapshotError::ValueTooLarge);
            }

            total_size = total_size
                .saturating_add(key.len())
                .saturating_add(value.len());

            if total_size > MAX_TOTAL_SIZE {
                return Err(EnvironmentSnapshotError::SnapshotTooLarge);
            }
        }

        for optional in [
            self.compiler_version.as_ref(),
            self.runtime_version.as_ref(),
            self.hardware_identifier.as_ref(),
        ] {
            if optional
                .is_some_and(|value| value.len() > MAX_VALUE_LENGTH)
            {
                return Err(EnvironmentSnapshotError::ValueTooLarge);
            }
        }

        Ok(())
    }
}

impl EnvironmentSnapshot {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn capture(
        input: EnvironmentSnapshotInput,
    ) -> Result<Self, EnvironmentSnapshotError> {
        input.validate()?;

        let mut snapshot = Self {
            schema_version: Self::CURRENT_VERSION,
            operating_system: input.operating_system,
            architecture: input.architecture,
            application_version: input.application_version,
            compiler_version: input.compiler_version,
            runtime_version: input.runtime_version,
            hardware_identifier: input.hardware_identifier,
            environment_variables: input.environment_variables,
            snapshot_digest: [0u8; 32],
        };

        snapshot.snapshot_digest = snapshot.calculate_digest();

        Ok(snapshot)
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    fn update_optional_string(
        hasher: &mut Sha256,
        value: Option<&str>,
    ) {
        match value {
            Some(value) => {
                hasher.update([1u8]);
                Self::update_string(hasher, value);
            }
            None => hasher.update([0u8]),
        }
    }

    pub fn calculate_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(self.schema_version.to_be_bytes());

        Self::update_string(&mut hasher, &self.operating_system);
        Self::update_string(&mut hasher, &self.architecture);
        Self::update_string(&mut hasher, &self.application_version);

        Self::update_optional_string(
            &mut hasher,
            self.compiler_version.as_deref(),
        );

        Self::update_optional_string(
            &mut hasher,
            self.runtime_version.as_deref(),
        );

        Self::update_optional_string(
            &mut hasher,
            self.hardware_identifier.as_deref(),
        );

        hasher.update(
            (self.environment_variables.len() as u64).to_be_bytes(),
        );

        for (key, value) in &self.environment_variables {
            Self::update_string(&mut hasher, key);
            Self::update_string(&mut hasher, value);
        }

        hasher.finalize().into()
    }

    pub fn validate(&self) -> Result<(), EnvironmentSnapshotError> {
        if self.schema_version != Self::CURRENT_VERSION {
            return Err(
                EnvironmentSnapshotError::UnsupportedVersion,
            );
        }

        let input = EnvironmentSnapshotInput {
            operating_system: self.operating_system.clone(),
            architecture: self.architecture.clone(),
            application_version: self.application_version.clone(),
            compiler_version: self.compiler_version.clone(),
            runtime_version: self.runtime_version.clone(),
            hardware_identifier: self.hardware_identifier.clone(),
            environment_variables: self.environment_variables.clone(),
        };

        input.validate()?;

        if self.calculate_digest() != self.snapshot_digest {
            return Err(EnvironmentSnapshotError::DigestMismatch);
        }

        Ok(())
    }

    pub fn digest_hex(&self) -> String {
        self.snapshot_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn is_same_environment(
        &self,
        other: &Self,
    ) -> bool {
        self.snapshot_digest == other.snapshot_digest
            && self.schema_version == other.schema_version
    }
}

/// Captures a conservative allowlist of environment variables.
///
/// Values such as PATH, HOME, USERPROFILE, and arbitrary process
/// environment variables are deliberately excluded by default.
pub fn capture_allowlisted_variables(
    allowed_keys: &[&str],
) -> BTreeMap<String, String> {
    let mut captured = BTreeMap::new();

    for key in allowed_keys {
        if !is_safe_environment_key(key) {
            continue;
        }

        if let Ok(value) = std::env::var(key) {
            if value.len() <= MAX_VALUE_LENGTH {
                captured.insert((*key).to_string(), value);
            }
        }
    }

    captured
}

fn is_safe_environment_key(key: &str) -> bool {
    let normalized = key.to_ascii_uppercase();

    let sensitive_fragments = [
        "PASSWORD",
        "SECRET",
        "TOKEN",
        "API_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH",
        "ACCESS_KEY",
    ];

    !sensitive_fragments
        .iter()
        .any(|fragment| normalized.contains(fragment))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> EnvironmentSnapshotInput {
        let mut variables = BTreeMap::new();

        variables.insert(
            "VERITAS_MODE".to_string(),
            "research".to_string(),
        );

        variables.insert(
            "VERITAS_PRECISION".to_string(),
            "f64".to_string(),
        );

        EnvironmentSnapshotInput {
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            application_version: "1.0.0".to_string(),
            compiler_version: Some("rustc-1.85".to_string()),
            runtime_version: Some("native".to_string()),
            hardware_identifier: None,
            environment_variables: variables,
        }
    }

    #[test]
    fn captures_valid_environment() {
        let snapshot = EnvironmentSnapshot::capture(sample_input())
            .expect("snapshot capture");

        assert!(snapshot.validate().is_ok());
        assert_eq!(snapshot.schema_version, 1);
    }

    #[test]
    fn digest_is_deterministic() {
        let first = EnvironmentSnapshot::capture(sample_input())
            .expect("first snapshot");

        let second = EnvironmentSnapshot::capture(sample_input())
            .expect("second snapshot");

        assert_eq!(first.snapshot_digest, second.snapshot_digest);
    }

    #[test]
    fn detects_modified_environment_value() {
        let mut snapshot = EnvironmentSnapshot::capture(sample_input())
            .expect("snapshot");

        snapshot.environment_variables.insert(
            "VERITAS_MODE".to_string(),
            "production".to_string(),
        );

        assert_eq!(
            snapshot.validate(),
            Err(EnvironmentSnapshotError::DigestMismatch)
        );
    }

    #[test]
    fn rejects_empty_operating_system() {
        let mut input = sample_input();
        input.operating_system.clear();

        assert_eq!(
            input.validate(),
            Err(EnvironmentSnapshotError::InvalidRequiredField)
        );
    }

    #[test]
    fn rejects_invalid_environment_key() {
        let mut input = sample_input();

        input.environment_variables.insert(
            "INVALID KEY".to_string(),
            "value".to_string(),
        );

        assert_eq!(
            input.validate(),
            Err(EnvironmentSnapshotError::InvalidKey)
        );
    }

    #[test]
    fn rejects_oversized_environment_value() {
        let mut input = sample_input();

        input.environment_variables.insert(
            "VERITAS_MODE".to_string(),
            "x".repeat(MAX_VALUE_LENGTH + 1),
        );

        assert_eq!(
            input.validate(),
            Err(EnvironmentSnapshotError::ValueTooLarge)
        );
    }

    #[test]
    fn detects_different_environments() {
        let first = EnvironmentSnapshot::capture(sample_input())
            .expect("first snapshot");

        let mut changed = sample_input();
        changed.architecture = "aarch64".to_string();

        let second = EnvironmentSnapshot::capture(changed)
            .expect("second snapshot");

        assert!(!first.is_same_environment(&second));
    }

    #[test]
    fn excludes_sensitive_environment_keys() {
        assert!(!is_safe_environment_key("API_KEY"));
        assert!(!is_safe_environment_key("DATABASE_PASSWORD"));
        assert!(!is_safe_environment_key("PRIVATE_KEY"));
        assert!(is_safe_environment_key("VERITAS_MODE"));
    }

    #[test]
    fn digest_hex_has_expected_length() {
        let snapshot = EnvironmentSnapshot::capture(sample_input())
            .expect("snapshot");

        assert_eq!(snapshot.digest_hex().len(), 64);
    }
}
