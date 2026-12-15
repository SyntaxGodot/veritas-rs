//! Semantic validation for VERITAS archive provenance records.

use std::collections::BTreeSet;
use std::fmt;

use crate::archive_provenance::{
    ArchiveProvenance,
    ProvenanceError,
};

/// Context supplied to provenance validation.
#[derive(Debug, Clone, Default)]
pub struct ProvenanceValidationContext {
    /// Artifact identifiers known to the caller.
    pub known_artifact_ids: BTreeSet<String>,

    /// Optional upper bound for accepted creation timestamps.
    pub maximum_created_at_unix: Option<u64>,

    /// Whether all referenced inputs must be present in known_artifact_ids.
    pub require_known_inputs: bool,
}

/// A semantic validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceFinding {
    pub code: String,
    pub message: String,
    pub artifact_id: Option<String>,
}

/// Result of validating provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceValidationReport {
    pub valid: bool,
    pub findings: Vec<ProvenanceFinding>,
    pub checked_input_count: usize,
}

impl ProvenanceValidationReport {
    pub fn has_errors(&self) -> bool {
        !self.findings.is_empty()
    }
}

/// Validates a provenance record against external context.
///
/// This function does not prove that an input artifact actually existed.
/// It only checks membership in the caller-supplied identifier set.
pub fn validate_provenance(
    provenance: &ArchiveProvenance,
    context: &ProvenanceValidationContext,
) -> Result<ProvenanceValidationReport, ProvenanceValidationError> {
    provenance
        .validate()
        .map_err(ProvenanceValidationError::Structural)?;

    let mut findings = Vec::new();

    if context
        .maximum_created_at_unix
        .is_some_and(|maximum| provenance.created_at_unix > maximum)
    {
        findings.push(ProvenanceFinding {
            code: "CREATION_TIME_IN_FUTURE".to_string(),
            message: "provenance creation time exceeds the configured maximum"
                .to_string(),
            artifact_id: Some(provenance.artifact_id.clone()),
        });
    }

    for input in &provenance.inputs {
        if input.artifact_id == provenance.artifact_id {
            findings.push(ProvenanceFinding {
                code: "SELF_REFERENTIAL_INPUT".to_string(),
                message: "an artifact cannot be its own provenance input".to_string(),
                artifact_id: Some(input.artifact_id.clone()),
            });
        }

        if context.require_known_inputs
            && !context.known_artifact_ids.contains(&input.artifact_id)
        {
            findings.push(ProvenanceFinding {
                code: "UNKNOWN_INPUT_ARTIFACT".to_string(),
                message: "input artifact is not present in the supplied artifact set"
                    .to_string(),
                artifact_id: Some(input.artifact_id.clone()),
            });
        }
    }

    let valid = findings.is_empty();

    Ok(ProvenanceValidationReport {
        valid,
        findings,
        checked_input_count: provenance.inputs.len(),
    })
}

/// Errors that prevent semantic validation from running.
#[derive(Debug)]
pub enum ProvenanceValidationError {
    Structural(ProvenanceError),
}

impl fmt::Display for ProvenanceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structural(error) => {
                write!(formatter, "provenance structure is invalid: {error}")
            }
        }
    }
}

impl std::error::Error for ProvenanceValidationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_provenance::{
        ArchiveProvenance,
        ProvenanceInput,
        ProvenanceOrigin,
        ProvenanceSoftware,
    };

    fn provenance() -> ArchiveProvenance {
        ArchiveProvenance::new(
            "prov-001",
            "artifact-001",
            ProvenanceOrigin::ResearchExperiment,
            "veritas-pipeline",
            ProvenanceSoftware {
                name: "VERITAS-RS".to_string(),
                version: "0.1.0".to_string(),
                build_identifier: None,
            },
            100,
        )
        .unwrap()
    }

    fn input(id: &str) -> ProvenanceInput {
        ProvenanceInput {
            artifact_id: id.to_string(),
            digest_algorithm: "sha256".to_string(),
            digest_hex: "a".repeat(64),
            role: "dataset".to_string(),
        }
    }

    #[test]
    fn accepts_known_input_artifacts() {
        let mut record = provenance();
        record.add_input(input("dataset-001")).unwrap();

        let mut context = ProvenanceValidationContext::default();
        context.known_artifact_ids.insert("dataset-001".to_string());
        context.require_known_inputs = true;

        let report = validate_provenance(&record, &context).unwrap();

        assert!(report.valid);
        assert_eq!(report.checked_input_count, 1);
    }

    #[test]
    fn reports_unknown_input_artifact() {
        let mut record = provenance();
        record.add_input(input("missing-dataset")).unwrap();

        let context = ProvenanceValidationContext {
            require_known_inputs: true,
            ..Default::default()
        };

        let report = validate_provenance(&record, &context).unwrap();

        assert!(!report.valid);
        assert_eq!(
            report.findings[0].code,
            "UNKNOWN_INPUT_ARTIFACT"
        );
    }

    #[test]
    fn detects_self_referential_input() {
        let mut record = provenance();
        record.add_input(input("artifact-001")).unwrap();

        let report = validate_provenance(
            &record,
            &ProvenanceValidationContext::default(),
        )
        .unwrap();

        assert!(!report.valid);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.code == "SELF_REFERENTIAL_INPUT"));
    }

    #[test]
    fn detects_creation_time_after_configured_maximum() {
        let record = provenance();

        let context = ProvenanceValidationContext {
            maximum_created_at_unix: Some(50),
            ..Default::default()
        };

        let report = validate_provenance(&record, &context).unwrap();

        assert!(!report.valid);
        assert_eq!(
            report.findings[0].code,
            "CREATION_TIME_IN_FUTURE"
        );
    }

    #[test]
    fn does_not_require_known_inputs_by_default() {
        let mut record = provenance();
        record.add_input(input("external-dataset")).unwrap();

        let report = validate_provenance(
            &record,
            &ProvenanceValidationContext::default(),
        )
        .unwrap();

        assert!(report.valid);
    }

    #[test]
    fn reports_empty_input_set() {
        let report = validate_provenance(
            &provenance(),
            &ProvenanceValidationContext::default(),
        )
        .unwrap();

        assert!(report.valid);
        assert_eq!(report.checked_input_count, 0);
    }
}
