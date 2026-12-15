//! Metadata validation rules for VERITAS archive artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Maximum permitted metadata key length.
pub const MAX_METADATA_KEY_LENGTH: usize = 128;

/// Maximum permitted metadata value length.
pub const MAX_METADATA_VALUE_LENGTH: usize = 4096;

/// Maximum permitted number of metadata entries.
pub const MAX_METADATA_ENTRIES: usize = 256;

/// Metadata supplied for validation.
pub type ArchiveMetadata = BTreeMap<String, String>;

/// Severity of a metadata validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataSeverity {
    Error,
    Warning,
}

/// A metadata validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataFinding {
    pub code: String,
    pub severity: MetadataSeverity,
    pub key: Option<String>,
    pub message: String,
}

/// Metadata validation configuration.
#[derive(Debug, Clone)]
pub struct MetadataValidationPolicy {
    pub required_keys: BTreeSet<String>,
    pub reserved_keys: BTreeSet<String>,
    pub reject_unknown_reserved_keys: bool,
    pub maximum_entries: usize,
    pub maximum_key_length: usize,
    pub maximum_value_length: usize,
}

impl Default for MetadataValidationPolicy {
    fn default() -> Self {
        Self {
            required_keys: BTreeSet::new(),
            reserved_keys: BTreeSet::new(),
            reject_unknown_reserved_keys: true,
            maximum_entries: MAX_METADATA_ENTRIES,
            maximum_key_length: MAX_METADATA_KEY_LENGTH,
            maximum_value_length: MAX_METADATA_VALUE_LENGTH,
        }
    }
}

/// Result of validating archive metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataValidationReport {
    pub valid: bool,
    pub checked_entries: usize,
    pub findings: Vec<MetadataFinding>,
}

impl MetadataValidationReport {
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == MetadataSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == MetadataSeverity::Warning)
            .count()
    }
}

/// Validates metadata against a policy.
pub fn validate_metadata(
    metadata: &ArchiveMetadata,
    policy: &MetadataValidationPolicy,
) -> MetadataValidationReport {
    let mut findings = Vec::new();

    if metadata.len() > policy.maximum_entries {
        findings.push(MetadataFinding {
            code: "TOO_MANY_ENTRIES".to_string(),
            severity: MetadataSeverity::Error,
            key: None,
            message: format!(
                "metadata contains {} entries; maximum is {}",
                metadata.len(),
                policy.maximum_entries
            ),
        });
    }

    for required in &policy.required_keys {
        if !metadata.contains_key(required) {
            findings.push(MetadataFinding {
                code: "MISSING_REQUIRED_KEY".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(required.clone()),
                message: format!("required metadata key is missing: {required}"),
            });
        }
    }

    for (key, value) in metadata {
        if key.trim().is_empty() {
            findings.push(MetadataFinding {
                code: "EMPTY_KEY".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(key.clone()),
                message: "metadata key cannot be empty".to_string(),
            });
        }

        if key.len() > policy.maximum_key_length {
            findings.push(MetadataFinding {
                code: "KEY_TOO_LONG".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(key.clone()),
                message: format!(
                    "metadata key exceeds {} bytes",
                    policy.maximum_key_length
                ),
            });
        }

        if value.len() > policy.maximum_value_length {
            findings.push(MetadataFinding {
                code: "VALUE_TOO_LONG".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(key.clone()),
                message: format!(
                    "metadata value exceeds {} bytes",
                    policy.maximum_value_length
                ),
            });
        }

        if value.contains('\0') {
            findings.push(MetadataFinding {
                code: "NULL_BYTE_IN_VALUE".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(key.clone()),
                message: "metadata value contains a null byte".to_string(),
            });
        }

        if policy.reserved_keys.contains(key)
            && policy.reject_unknown_reserved_keys
            && value.trim().is_empty()
        {
            findings.push(MetadataFinding {
                code: "EMPTY_RESERVED_VALUE".to_string(),
                severity: MetadataSeverity::Error,
                key: Some(key.clone()),
                message: "reserved metadata key has an empty value".to_string(),
            });
        }
    }

    let valid = !findings
        .iter()
        .any(|finding| finding.severity == MetadataSeverity::Error);

    MetadataValidationReport {
        valid,
        checked_entries: metadata.len(),
        findings,
    }
}

/// Metadata validation errors for invalid policy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataPolicyError {
    ZeroMaximumEntries,
    ZeroMaximumKeyLength,
    ZeroMaximumValueLength,
    EmptyRequiredKey,
}

impl fmt::Display for MetadataPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaximumEntries => {
                write!(formatter, "maximum metadata entries must be positive")
            }
            Self::ZeroMaximumKeyLength => {
                write!(formatter, "maximum key length must be positive")
            }
            Self::ZeroMaximumValueLength => {
                write!(formatter, "maximum value length must be positive")
            }
            Self::EmptyRequiredKey => {
                write!(formatter, "required metadata key cannot be empty")
            }
        }
    }
}

impl std::error::Error for MetadataPolicyError {}

impl MetadataValidationPolicy {
    /// Checks whether the policy itself is usable.
    pub fn validate(&self) -> Result<(), MetadataPolicyError> {
        if self.maximum_entries == 0 {
            return Err(MetadataPolicyError::ZeroMaximumEntries);
        }

        if self.maximum_key_length == 0 {
            return Err(MetadataPolicyError::ZeroMaximumKeyLength);
        }

        if self.maximum_value_length == 0 {
            return Err(MetadataPolicyError::ZeroMaximumValueLength);
        }

        if self.required_keys.iter().any(|key| key.trim().is_empty()) {
            return Err(MetadataPolicyError::EmptyRequiredKey);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> ArchiveMetadata {
        BTreeMap::from([
            ("creator".to_string(), "VERITAS-RS".to_string()),
            ("version".to_string(), "0.1.0".to_string()),
        ])
    }

    #[test]
    fn accepts_valid_metadata() {
        let report = validate_metadata(
            &metadata(),
            &MetadataValidationPolicy::default(),
        );

        assert!(report.valid);
        assert_eq!(report.checked_entries, 2);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn detects_missing_required_key() {
        let policy = MetadataValidationPolicy {
            required_keys: BTreeSet::from(["license".to_string()]),
            ..Default::default()
        };

        let report = validate_metadata(&metadata(), &policy);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "MISSING_REQUIRED_KEY"
        }));
    }

    #[test]
    fn detects_too_many_entries() {
        let policy = MetadataValidationPolicy {
            maximum_entries: 1,
            ..Default::default()
        };

        let report = validate_metadata(&metadata(), &policy);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "TOO_MANY_ENTRIES"
        }));
    }

    #[test]
    fn detects_long_keys() {
        let values = BTreeMap::from([("long-key".to_string(), "value".to_string())]);

        let policy = MetadataValidationPolicy {
            maximum_key_length: 3,
            ..Default::default()
        };

        let report = validate_metadata(&values, &policy);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "KEY_TOO_LONG"
        }));
    }

    #[test]
    fn detects_long_values() {
        let values = BTreeMap::from([("key".to_string(), "value".repeat(5))]);

        let policy = MetadataValidationPolicy {
            maximum_value_length: 10,
            ..Default::default()
        };

        let report = validate_metadata(&values, &policy);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "VALUE_TOO_LONG"
        }));
    }

    #[test]
    fn detects_null_bytes() {
        let values = BTreeMap::from([("key".to_string(), "a\0b".to_string())]);

        let report = validate_metadata(
            &values,
            &MetadataValidationPolicy::default(),
        );

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "NULL_BYTE_IN_VALUE"
        }));
    }

    #[test]
    fn detects_empty_reserved_value() {
        let policy = MetadataValidationPolicy {
            reserved_keys: BTreeSet::from(["signature".to_string()]),
            ..Default::default()
        };

        let values =
            BTreeMap::from([("signature".to_string(), " ".to_string())]);

        let report = validate_metadata(&values, &policy);

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "EMPTY_RESERVED_VALUE"
        }));
    }

    #[test]
    fn validates_policy_configuration() {
        let policy = MetadataValidationPolicy {
            maximum_entries: 0,
            ..Default::default()
        };

        assert_eq!(
            policy.validate(),
            Err(MetadataPolicyError::ZeroMaximumEntries)
        );
    }

    #[test]
    fn serializes_validation_report() {
        let report = validate_metadata(
            &metadata(),
            &MetadataValidationPolicy::default(),
        );

        let json = serde_json::to_string(&report).unwrap();
        let restored: MetadataValidationReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
    }
}
