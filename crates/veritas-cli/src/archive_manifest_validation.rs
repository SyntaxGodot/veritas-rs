//! Semantic validation engine for VERITAS archive manifests.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::archive_manifest::{
    ArchiveManifest,
    ArchiveManifestError,
};

/// Severity assigned to a manifest validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestFindingSeverity {
    Error,
    Warning,
}

/// A single manifest validation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFinding {
    pub code: String,
    pub severity: ManifestFindingSeverity,
    pub message: String,
    pub field_path: Option<String>,
}

/// Optional expectations supplied by the caller.
#[derive(Debug, Clone, Default)]
pub struct ManifestValidationContext {
    pub expected_artifact_id: Option<String>,
    pub expected_archive_digest: Option<String>,

    /// Maps archive-relative file paths to expected SHA-256 digests.
    pub expected_file_digests: BTreeMap<String, String>,

    /// Require every manifest file to appear in expected_file_digests.
    pub require_all_files_known: bool,

    /// Reject manifests with no file entries.
    pub require_non_empty_manifest: bool,
}

/// Complete result of manifest validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestValidationReport {
    pub valid: bool,
    pub findings: Vec<ManifestFinding>,
    pub checked_file_count: usize,
}

impl ManifestValidationReport {
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| {
                finding.severity == ManifestFindingSeverity::Error
            })
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| {
                finding.severity == ManifestFindingSeverity::Warning
            })
            .count()
    }
}

/// Runs structural and contextual manifest validation.
pub fn validate_manifest(
    manifest: &ArchiveManifest,
    context: &ManifestValidationContext,
) -> Result<ManifestValidationReport, ManifestValidationError> {
    manifest
        .validate()
        .map_err(ManifestValidationError::Structural)?;

    let mut findings = Vec::new();

    if context.require_non_empty_manifest && manifest.files.is_empty() {
        findings.push(ManifestFinding {
            code: "EMPTY_MANIFEST".to_string(),
            severity: ManifestFindingSeverity::Error,
            message: "manifest contains no file entries".to_string(),
            field_path: Some("files".to_string()),
        });
    }

    if let Some(expected) = &context.expected_artifact_id {
        if expected != &manifest.artifact_id {
            findings.push(ManifestFinding {
                code: "ARTIFACT_ID_MISMATCH".to_string(),
                severity: ManifestFindingSeverity::Error,
                message: "manifest artifact ID does not match the expected ID"
                    .to_string(),
                field_path: Some("artifact_id".to_string()),
            });
        }
    }

    if let Some(expected) = &context.expected_archive_digest {
        if expected != &manifest.archive_digest {
            findings.push(ManifestFinding {
                code: "ARCHIVE_DIGEST_MISMATCH".to_string(),
                severity: ManifestFindingSeverity::Error,
                message: "archive digest does not match the expected digest"
                    .to_string(),
                field_path: Some("archive_digest".to_string()),
            });
        }
    }

    for file in &manifest.files {
        match context.expected_file_digests.get(&file.path) {
            Some(expected_digest) => {
                if expected_digest != &file.sha256 {
                    findings.push(ManifestFinding {
                        code: "FILE_DIGEST_MISMATCH".to_string(),
                        severity: ManifestFindingSeverity::Error,
                        message: format!(
                            "file digest differs from expected digest for {}",
                            file.path
                        ),
                        field_path: Some(format!("files.{}.sha256", file.path)),
                    });
                }
            }
            None if context.require_all_files_known => {
                findings.push(ManifestFinding {
                    code: "UNKNOWN_FILE".to_string(),
                    severity: ManifestFindingSeverity::Error,
                    message: format!(
                        "file is absent from the expected file inventory: {}",
                        file.path
                    ),
                    field_path: Some(format!("files.{}", file.path)),
                });
            }
            None => {
                findings.push(ManifestFinding {
                    code: "UNVERIFIED_FILE".to_string(),
                    severity: ManifestFindingSeverity::Warning,
                    message: format!(
                        "no expected digest was supplied for {}",
                        file.path
                    ),
                    field_path: Some(format!("files.{}.sha256", file.path)),
                });
            }
        }
    }

    let valid = !findings.iter().any(|finding| {
        finding.severity == ManifestFindingSeverity::Error
    });

    Ok(ManifestValidationReport {
        valid,
        findings,
        checked_file_count: manifest.files.len(),
    })
}

/// Errors that prevent contextual manifest validation.
#[derive(Debug)]
pub enum ManifestValidationError {
    Structural(ArchiveManifestError),
}

impl fmt::Display for ManifestValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structural(error) => {
                write!(formatter, "manifest structure is invalid: {error}")
            }
        }
    }
}

impl std::error::Error for ManifestValidationError {}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::archive_manifest::{
        ArchiveManifest,
        ManifestFile,
    };

    fn digest(character: char) -> String {
        std::iter::repeat(character).take(64).collect()
    }

    fn manifest() -> ArchiveManifest {
        let mut value = ArchiveManifest::new(
            "manifest-001",
            "artifact-001",
            "1.0.0",
            1_800_000_000,
            digest('a'),
        );

        value
            .add_file(ManifestFile::new(
                "data/input.json",
                digest('b'),
                128,
                "data",
            ))
            .unwrap();

        value
    }

    #[test]
    fn accepts_matching_expectations() {
        let mut context = ManifestValidationContext::default();
        context.expected_artifact_id = Some("artifact-001".to_string());
        context.expected_archive_digest = Some(digest('a'));
        context
            .expected_file_digests
            .insert("data/input.json".to_string(), digest('b'));
        context.require_all_files_known = true;
        context.require_non_empty_manifest = true;

        let report = validate_manifest(&manifest(), &context).unwrap();

        assert!(report.valid);
        assert_eq!(report.error_count(), 0);
        assert_eq!(report.warning_count(), 0);
        assert_eq!(report.checked_file_count, 1);
    }

    #[test]
    fn detects_artifact_id_mismatch() {
        let context = ManifestValidationContext {
            expected_artifact_id: Some("different-artifact".to_string()),
            ..Default::default()
        };

        let report = validate_manifest(&manifest(), &context).unwrap();

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "ARTIFACT_ID_MISMATCH"
        }));
    }

    #[test]
    fn detects_archive_digest_mismatch() {
        let context = ManifestValidationContext {
            expected_archive_digest: Some(digest('c')),
            ..Default::default()
        };

        let report = validate_manifest(&manifest(), &context).unwrap();

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "ARCHIVE_DIGEST_MISMATCH"
        }));
    }

    #[test]
    fn detects_file_digest_mismatch() {
        let mut context = ManifestValidationContext::default();
        context
            .expected_file_digests
            .insert("data/input.json".to_string(), digest('c'));

        let report = validate_manifest(&manifest(), &context).unwrap();

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "FILE_DIGEST_MISMATCH"
        }));
    }

    #[test]
    fn detects_unknown_file_when_required() {
        let context = ManifestValidationContext {
            require_all_files_known: true,
            ..Default::default()
        };

        let report = validate_manifest(&manifest(), &context).unwrap();

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "UNKNOWN_FILE"
        }));
    }

    #[test]
    fn reports_unverified_file_as_warning_by_default() {
        let report = validate_manifest(
            &manifest(),
            &ManifestValidationContext::default(),
        )
        .unwrap();

        assert!(report.valid);
        assert_eq!(report.warning_count(), 1);
        assert_eq!(report.error_count(), 0);
    }

    #[test]
    fn detects_empty_manifest_when_required() {
        let mut value = manifest();
        value.files.clear();

        let context = ManifestValidationContext {
            require_non_empty_manifest: true,
            ..Default::default()
        };

        let report = validate_manifest(&value, &context).unwrap();

        assert!(!report.valid);
        assert!(report.findings.iter().any(|finding| {
            finding.code == "EMPTY_MANIFEST"
        }));
    }

    #[test]
    fn serializes_validation_report() {
        let report = validate_manifest(
            &manifest(),
            &ManifestValidationContext::default(),
        )
        .unwrap();

        let json = serde_json::to_string(&report).unwrap();
        let restored: ManifestValidationReport =
            serde_json::from_str(&json).unwrap();

        assert_eq!(report, restored);
    }
}
