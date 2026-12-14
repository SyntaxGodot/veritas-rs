
use serde::{Deserialize, Serialize};
use veritas_core::{VeritasResult, VeritasError};

/// Current environment metadata schema version.
pub const ENVIRONMENT_SCHEMA_VERSION: u32 = 1;

/// Describes the execution environment recorded for an experiment.
///
/// Platform constants identify the compilation target, not necessarily
/// the exact physical machine or runtime environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentMetadata {
    /// Metadata schema version.
    pub schema_version: u32,

    /// Operating system target.
    pub operating_system: String,

    /// CPU architecture target.
    pub architecture: String,

    /// Optional compiler target triple.
    pub target_triple: Option<String>,

    /// Optional Rust compiler version supplied by the caller.
    pub rustc_version: Option<String>,

    /// VERITAS-RS package version.
    pub veritas_version: String,

    /// Optional CPU model description supplied by the caller.
    pub cpu_model: Option<String>,

    /// Optional runtime name.
    pub runtime_name: Option<String>,

    /// Optional runtime version.
    pub runtime_version: Option<String>,

    /// Optional fingerprint of the dependency set.
    pub dependency_fingerprint: Option<String>,

    /// Optional fingerprint of the experiment configuration.
    pub configuration_fingerprint: Option<String>,

    /// Optional random seed used by the experiment.
    pub random_seed: Option<u64>,

    /// Whether deterministic execution was explicitly enabled.
    ///
    /// `None` means that the setting is unknown or was not recorded.
    pub deterministic_execution: Option<bool>,
}

impl EnvironmentMetadata {
    /// Creates metadata using explicitly supplied platform information.
    #[must_use]
    pub fn new(
        operating_system: impl Into<String>,
        architecture: impl Into<String>,
        veritas_version: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: ENVIRONMENT_SCHEMA_VERSION,
            operating_system: operating_system.into(),
            architecture: architecture.into(),
            target_triple: None,
            rustc_version: None,
            veritas_version: veritas_version.into(),
            cpu_model: None,
            runtime_name: None,
            runtime_version: None,
            dependency_fingerprint: None,
            configuration_fingerprint: None,
            random_seed: None,
            deterministic_execution: None,
        }
    }

    /// Creates metadata using the current Rust compilation target.
    ///
    /// The OS and architecture values are target identifiers. They do not
    /// identify the exact host hardware or operating-system build.
    #[must_use]
    pub fn from_current_platform(rustc_version: Option<String>) -> Self {
        let mut metadata = Self::new(
            std::env::consts::OS,
            std::env::consts::ARCH,
            env!("CARGO_PKG_VERSION"),
        );

        metadata.rustc_version = rustc_version;
        metadata
    }

    /// Validates required fields and optional string values.
    pub fn validate(&self) -> VeritasResult<()> {
        if self.schema_version != ENVIRONMENT_SCHEMA_VERSION {
            return Err(VeritasError::InvalidInput(format!(
                "Unsupported environment schema version: {}",
                self.schema_version
            )));
        }

        if self.operating_system.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Operating system must not be empty".to_owned(),
            ));
        }

        if self.architecture.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "Architecture must not be empty".to_owned(),
            ));
        }

        if self.veritas_version.trim().is_empty() {
            return Err(VeritasError::InvalidInput(
                "VERITAS-RS version must not be empty".to_owned(),
            ));
        }

        let optional_strings = [
            ("target triple", self.target_triple.as_deref()),
            ("Rust compiler version", self.rustc_version.as_deref()),
            ("CPU model", self.cpu_model.as_deref()),
            ("runtime name", self.runtime_name.as_deref()),
            ("runtime version", self.runtime_version.as_deref()),
            (
                "dependency fingerprint",
                self.dependency_fingerprint.as_deref(),
            ),
            (
                "configuration fingerprint",
                self.configuration_fingerprint.as_deref(),
            ),
        ];

        for (field_name, value) in optional_strings {
            if value.is_some_and(|value| value.trim().is_empty()) {
                return Err(VeritasError::InvalidInput(format!(
                    "{field_name} must not be empty when provided"
                )));
            }
        }

        Ok(())
    }
}

/// Fingerprint of a serialized environment metadata record.
///
/// This fingerprint identifies the recorded metadata, not every property
/// of the actual machine or execution environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFingerprint {
    /// Fingerprinting algorithm.
    pub algorithm: String,

    /// Environment metadata schema version.
    pub schema_version: u32,

    /// Description of the serialization convention.
    pub canonicalization: String,

    /// Lowercase hexadecimal digest.
    pub digest_hex: String,
}

impl EnvironmentFingerprint {
    /// Computes a deterministic BLAKE3 fingerprint of environment metadata.
    ///
    /// The struct's declared field order is used by the JSON serializer.
    /// Changing the schema or serialization convention may change the digest.
    pub fn compute(metadata: &EnvironmentMetadata) -> VeritasResult<Self> {
        metadata.validate()?;

        let serialized = serde_json::to_vec(metadata)?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"VERITAS-RS:ENVIRONMENT:v1\0");
        hasher.update(&serialized);

        Ok(Self {
            algorithm: "blake3".to_owned(),
            schema_version: metadata.schema_version,
            canonicalization: "serde-json-struct-order-v1".to_owned(),
            digest_hex: hasher.finalize().to_hex().to_string(),
        })
    }
}

/// Identifies a field that differs between two environment records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnvironmentMismatch {
    /// Operating system differs.
    OperatingSystem,

    /// Architecture differs.
    Architecture,

    /// Target triple differs.
    TargetTriple,

    /// Rust compiler version differs.
    RustcVersion,

    /// VERITAS-RS version differs.
    VeritasVersion,

    /// CPU model differs.
    CpuModel,

    /// Runtime name differs.
    RuntimeName,

    /// Runtime version differs.
    RuntimeVersion,

    /// Dependency fingerprint differs.
    DependencyFingerprint,

    /// Configuration fingerprint differs.
    ConfigurationFingerprint,

    /// Random seed differs.
    RandomSeed,

    /// Deterministic execution setting differs.
    DeterministicExecution,

    /// Metadata schema version differs.
    SchemaVersion,
}

/// Result of comparing two environment metadata records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentReport {
    /// True when no recorded fields differ.
    pub compatible: bool,

    /// Fields that differ between the records.
    pub mismatches: Vec<EnvironmentMismatch>,

    /// Fingerprint of the reference environment.
    pub reference_fingerprint: EnvironmentFingerprint,

    /// Fingerprint of the observed environment.
    pub observed_fingerprint: EnvironmentFingerprint,
}

/// Compares a reference environment with an observed environment.
///
/// Optional values match when both sides are `None`, or when both contain
/// the same value. A missing value on only one side is a mismatch.
///
/// Compatibility means equality of the recorded metadata fields. It does
/// not establish that the environments are scientifically equivalent.
pub fn compare_environments(
    reference: &EnvironmentMetadata,
    observed: &EnvironmentMetadata,
) -> VeritasResult<EnvironmentReport> {
    reference.validate()?;
    observed.validate()?;

    let reference_fingerprint = EnvironmentFingerprint::compute(reference)?;
    let observed_fingerprint = EnvironmentFingerprint::compute(observed)?;

    let mut mismatches = Vec::new();

    macro_rules! compare_field {
        ($field:ident, $mismatch:ident) => {
            if reference.$field != observed.$field {
                mismatches.push(EnvironmentMismatch::$mismatch);
            }
        };
    }

    compare_field!(schema_version, SchemaVersion);
    compare_field!(operating_system, OperatingSystem);
    compare_field!(architecture, Architecture);
    compare_field!(target_triple, TargetTriple);
    compare_field!(rustc_version, RustcVersion);
    compare_field!(veritas_version, VeritasVersion);
    compare_field!(cpu_model, CpuModel);
    compare_field!(runtime_name, RuntimeName);
    compare_field!(runtime_version, RuntimeVersion);
    compare_field!(dependency_fingerprint, DependencyFingerprint);
    compare_field!(configuration_fingerprint, ConfigurationFingerprint);
    compare_field!(random_seed, RandomSeed);
    compare_field!(deterministic_execution, DeterministicExecution);

    Ok(EnvironmentReport {
        compatible: mismatches.is_empty(),
        mismatches,
        reference_fingerprint,
        observed_fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_environment() -> EnvironmentMetadata {
        let mut metadata =
            EnvironmentMetadata::new("linux", "x86_64", "0.1.0");

        metadata.target_triple =
            Some("x86_64-unknown-linux-gnu".to_owned());
        metadata.rustc_version = Some("rustc 1.85.0".to_owned());
        metadata.dependency_fingerprint = Some("deps-abc123".to_owned());
        metadata.configuration_fingerprint = Some("config-def456".to_owned());
        metadata.random_seed = Some(42);
        metadata.deterministic_execution = Some(true);

        metadata
    }

    #[test]
    fn identical_environments_are_compatible() {
        let reference = sample_environment();
        let observed = sample_environment();

        let report =
            compare_environments(&reference, &observed).unwrap();

        assert!(report.compatible);
        assert!(report.mismatches.is_empty());
        assert_eq!(
            report.reference_fingerprint,
            report.observed_fingerprint
        );
    }

    #[test]
    fn different_architectures_are_detected() {
        let reference = sample_environment();
        let mut observed = sample_environment();

        observed.architecture = "aarch64".to_owned();

        let report =
            compare_environments(&reference, &observed).unwrap();

        assert!(!report.compatible);
        assert!(
            report
                .mismatches
                .contains(&EnvironmentMismatch::Architecture)
        );
    }

    #[test]
    fn missing_optional_values_are_detected() {
        let reference = sample_environment();
        let mut observed = sample_environment();

        observed.rustc_version = None;

        let report =
            compare_environments(&reference, &observed).unwrap();

        assert!(
            report
                .mismatches
                .contains(&EnvironmentMismatch::RustcVersion)
        );
    }

    #[test]
    fn fingerprints_are_deterministic() {
        let metadata = sample_environment();

        let first = EnvironmentFingerprint::compute(&metadata).unwrap();
        let second = EnvironmentFingerprint::compute(&metadata).unwrap();

        assert_eq!(first, second);
        assert_eq!(first.algorithm, "blake3");
        assert_eq!(first.digest_hex.len(), 64);
    }

    #[test]
    fn changed_metadata_changes_fingerprint() {
        let original = sample_environment();
        let mut modified = sample_environment();

        modified.random_seed = Some(99);

        let first = EnvironmentFingerprint::compute(&original).unwrap();
        let second = EnvironmentFingerprint::compute(&modified).unwrap();

        assert_ne!(first.digest_hex, second.digest_hex);
    }

    #[test]
    fn rejects_empty_required_fields() {
        let mut metadata = sample_environment();
        metadata.operating_system.clear();

        assert!(metadata.validate().is_err());
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut metadata = sample_environment();
        metadata.schema_version = 999;

        assert!(metadata.validate().is_err());
    }

    #[test]
    fn current_platform_metadata_is_valid() {
        let metadata =
            EnvironmentMetadata::from_current_platform(None);

        assert!(metadata.validate().is_ok());
        assert!(!metadata.operating_system.is_empty());
        assert!(!metadata.architecture.is_empty());
        assert_eq!(metadata.deterministic_execution, None);
    }
}
