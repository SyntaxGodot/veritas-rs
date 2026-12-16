use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] =
    b"VERITAS-RS-REPRODUCIBILITY-FINGERPRINT-V1\0";

const MAX_IDENTIFIER_LENGTH: usize = 256;
const MAX_CONFIGURATION_SIZE: usize = 4 * 1024 * 1024;
const MAX_COMPONENTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityFingerprintInput {
    pub experiment_id: String,
    pub configuration: Vec<u8>,
    pub dataset_digest: [u8; 32],
    pub source_revision: String,
    pub dependency_lock_digest: [u8; 32],
    pub environment_digest: [u8; 32],
    pub random_seed: u64,
    pub additional_components: Vec<FingerprintComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintComponent {
    pub name: String,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityFingerprint {
    pub schema_version: u32,
    pub experiment_id: String,
    pub fingerprint: [u8; 32],
    pub configuration_digest: [u8; 32],
    pub dataset_digest: [u8; 32],
    pub source_revision: String,
    pub dependency_lock_digest: [u8; 32],
    pub environment_digest: [u8; 32],
    pub random_seed: u64,
    pub component_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReproducibilityFingerprintError {
    #[error("experiment identifier is invalid")]
    InvalidExperimentId,

    #[error("source revision is invalid")]
    InvalidSourceRevision,

    #[error("configuration exceeds the maximum allowed size")]
    ConfigurationTooLarge,

    #[error("too many additional fingerprint components")]
    TooManyComponents,

    #[error("fingerprint component name is invalid")]
    InvalidComponentName,

    #[error("duplicate fingerprint component name: {0}")]
    DuplicateComponentName,

    #[error("required digest must not be zero: {0}")]
    EmptyDigest(&'static str),
}

impl ReproducibilityFingerprintInput {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn validate(
        &self,
    ) -> Result<(), ReproducibilityFingerprintError> {
        if self.experiment_id.is_empty()
            || self.experiment_id.len() > MAX_IDENTIFIER_LENGTH
            || self.experiment_id.trim() != self.experiment_id
        {
            return Err(
                ReproducibilityFingerprintError::InvalidExperimentId,
            );
        }

        if self.source_revision.is_empty()
            || self.source_revision.len() > MAX_IDENTIFIER_LENGTH
            || self.source_revision.trim() != self.source_revision
        {
            return Err(
                ReproducibilityFingerprintError::InvalidSourceRevision,
            );
        }

        if self.configuration.len() > MAX_CONFIGURATION_SIZE {
            return Err(
                ReproducibilityFingerprintError::ConfigurationTooLarge,
            );
        }

        if self.additional_components.len() > MAX_COMPONENTS {
            return Err(
                ReproducibilityFingerprintError::TooManyComponents,
            );
        }

        if self.dataset_digest == [0u8; 32] {
            return Err(
                ReproducibilityFingerprintError::EmptyDigest(
                    "dataset",
                ),
            );
        }

        if self.dependency_lock_digest == [0u8; 32] {
            return Err(
                ReproducibilityFingerprintError::EmptyDigest(
                    "dependency lock",
                ),
            );
        }

        if self.environment_digest == [0u8; 32] {
            return Err(
                ReproducibilityFingerprintError::EmptyDigest(
                    "environment",
                ),
            );
        }

        let mut names = std::collections::BTreeSet::new();

        for component in &self.additional_components {
            if component.name.is_empty()
                || component.name.len() > MAX_IDENTIFIER_LENGTH
                || component.name.trim() != component.name
            {
                return Err(
                    ReproducibilityFingerprintError::InvalidComponentName,
                );
            }

            if !names.insert(component.name.as_str()) {
                return Err(
                    ReproducibilityFingerprintError::DuplicateComponentName(
                        component.name.clone(),
                    ),
                );
            }

            if component.digest == [0u8; 32] {
                return Err(
                    ReproducibilityFingerprintError::EmptyDigest(
                        "additional component",
                    ),
                );
            }
        }

        Ok(())
    }
}

impl ReproducibilityFingerprint {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn generate(
        input: &ReproducibilityFingerprintInput,
    ) -> Result<Self, ReproducibilityFingerprintError> {
        input.validate()?;

        let configuration_digest: [u8; 32] =
            Sha256::digest(&input.configuration).into();

        let mut hasher = Sha256::new();

        hasher.update(DOMAIN_SEPARATOR);
        hasher.update(Self::CURRENT_VERSION.to_be_bytes());

        Self::update_string(&mut hasher, &input.experiment_id);
        Self::update_bytes(&mut hasher, &configuration_digest);
        Self::update_bytes(&mut hasher, &input.dataset_digest);

        Self::update_string(&mut hasher, &input.source_revision);
        Self::update_bytes(
            &mut hasher,
            &input.dependency_lock_digest,
        );
        Self::update_bytes(
            &mut hasher,
            &input.environment_digest,
        );

        hasher.update(input.random_seed.to_be_bytes());

        let mut components = input.additional_components.clone();
        components.sort_by(|a, b| a.name.cmp(&b.name));

        hasher.update((components.len() as u64).to_be_bytes());

        for component in &components {
            Self::update_string(&mut hasher, &component.name);
            Self::update_bytes(&mut hasher, &component.digest);
        }

        let fingerprint = hasher.finalize().into();

        Ok(Self {
            schema_version: Self::CURRENT_VERSION,
            experiment_id: input.experiment_id.clone(),
            fingerprint,
            configuration_digest,
            dataset_digest: input.dataset_digest,
            source_revision: input.source_revision.clone(),
            dependency_lock_digest: input.dependency_lock_digest,
            environment_digest: input.environment_digest,
            random_seed: input.random_seed,
            component_count: components.len(),
        })
    }

    fn update_string(hasher: &mut Sha256, value: &str) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }

    fn update_bytes(hasher: &mut Sha256, value: &[u8]) {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value);
    }

    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn configuration_digest_hex(&self) -> String {
        self.configuration_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub fn is_same_run(
        &self,
        other: &Self,
    ) -> bool {
        self.schema_version == other.schema_version
            && self.fingerprint == other.fingerprint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> ReproducibilityFingerprintInput {
        ReproducibilityFingerprintInput {
            experiment_id: "experiment-001".to_string(),
            configuration: br#"{"learning_rate":0.001,"epochs":10}"#
                .to_vec(),
            dataset_digest: [1u8; 32],
            source_revision: "abc123def456".to_string(),
            dependency_lock_digest: [2u8; 32],
            environment_digest: [3u8; 32],
            random_seed: 42,
            additional_components: vec![
                FingerprintComponent {
                    name: "model".to_string(),
                    digest: [4u8; 32],
                },
            ],
        }
    }

    #[test]
    fn generates_valid_fingerprint() {
        let fingerprint =
            ReproducibilityFingerprint::generate(&sample_input())
                .expect("fingerprint generation should succeed");

        assert_eq!(
            fingerprint.schema_version,
            ReproducibilityFingerprint::CURRENT_VERSION
        );
        assert_eq!(fingerprint.component_count, 1);
        assert_eq!(fingerprint.fingerprint.len(), 32);
    }

    #[test]
    fn identical_inputs_generate_identical_fingerprints() {
        let first = ReproducibilityFingerprint::generate(&sample_input())
            .expect("first fingerprint");

        let second = ReproducibilityFingerprint::generate(&sample_input())
            .expect("second fingerprint");

        assert_eq!(first.fingerprint, second.fingerprint);
        assert!(first.is_same_run(&second));
    }

    #[test]
    fn changed_seed_changes_fingerprint() {
        let first_input = sample_input();

        let mut second_input = sample_input();
        second_input.random_seed += 1;

        let first = ReproducibilityFingerprint::generate(&first_input)
            .expect("first fingerprint");

        let second = ReproducibilityFingerprint::generate(&second_input)
            .expect("second fingerprint");

        assert_ne!(first.fingerprint, second.fingerprint);
    }

    #[test]
    fn changed_dataset_changes_fingerprint() {
        let first_input = sample_input();

        let mut second_input = sample_input();
        second_input.dataset_digest = [9u8; 32];

        let first = ReproducibilityFingerprint::generate(&first_input)
            .expect("first fingerprint");

        let second = ReproducibilityFingerprint::generate(&second_input)
            .expect("second fingerprint");

        assert_ne!(first.fingerprint, second.fingerprint);
    }

    #[test]
    fn component_order_does_not_change_fingerprint() {
        let mut first_input = sample_input();

        first_input.additional_components.push(
            FingerprintComponent {
                name: "metrics".to_string(),
                digest: [5u8; 32],
            },
        );

        let mut second_input = first_input.clone();
        second_input.additional_components.reverse();

        let first = ReproducibilityFingerprint::generate(&first_input)
            .expect("first fingerprint");

        let second = ReproducibilityFingerprint::generate(&second_input)
            .expect("second fingerprint");

        assert_eq!(first.fingerprint, second.fingerprint);
    }

    #[test]
    fn rejects_duplicate_component_names() {
        let mut input = sample_input();

        input.additional_components.push(
            FingerprintComponent {
                name: "model".to_string(),
                digest: [5u8; 32],
            },
        );

        assert!(matches!(
            input.validate(),
            Err(
                ReproducibilityFingerprintError::DuplicateComponentName(_)
            )
        ));
    }

    #[test]
    fn rejects_zero_dataset_digest() {
        let mut input = sample_input();
        input.dataset_digest = [0u8; 32];

        assert_eq!(
            input.validate(),
            Err(
                ReproducibilityFingerprintError::EmptyDigest("dataset")
            )
        );
    }

    #[test]
    fn rejects_empty_experiment_identifier() {
        let mut input = sample_input();
        input.experiment_id.clear();

        assert_eq!(
            input.validate(),
            Err(
                ReproducibilityFingerprintError::InvalidExperimentId
            )
        );
    }

    #[test]
    fn configuration_digest_is_deterministic() {
        let first = ReproducibilityFingerprint::generate(&sample_input())
            .expect("first fingerprint");

        let second = ReproducibilityFingerprint::generate(&sample_input())
            .expect("second fingerprint");

        assert_eq!(
            first.configuration_digest,
            second.configuration_digest
        );
        assert_eq!(
            first.configuration_digest_hex(),
            second.configuration_digest_hex()
        );
    }
}
