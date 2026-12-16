use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::reproducibility_comparison::{
    ReproducibilityComparator,
    ReproducibilityComparisonStatus,
    ReproducibilityDifference,
};
use crate::reproducibility_fingerprint::ReproducibilityFingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReproducibilityConclusion {
    SameRecordedInputs,
    DifferentRecordedInputs,
    InconsistentFingerprintMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityReport {
    pub schema_version: u32,
    pub left_experiment_id: String,
    pub right_experiment_id: String,
    pub left_fingerprint: String,
    pub right_fingerprint: String,
    pub conclusion: ReproducibilityConclusion,
    pub differences: Vec<ReproducibilityDifference>,
    pub generated_at_unix: u64,
    pub execution_equivalence_proven: bool,
    pub interpretation: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReproducibilityReportError {
    #[error("report generation timestamp must be nonzero")]
    InvalidTimestamp,

    #[error("experiment identifiers must not be empty")]
    InvalidExperimentIdentifier,
}

pub struct ReproducibilityReportGenerator;

impl ReproducibilityReportGenerator {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn generate(
        left: &ReproducibilityFingerprint,
        right: &ReproducibilityFingerprint,
        generated_at_unix: u64,
    ) -> Result<ReproducibilityReport, ReproducibilityReportError> {
        if generated_at_unix == 0 {
            return Err(ReproducibilityReportError::InvalidTimestamp);
        }

        if left.experiment_id.trim().is_empty()
            || right.experiment_id.trim().is_empty()
        {
            return Err(
                ReproducibilityReportError::InvalidExperimentIdentifier,
            );
        }

        let comparison = ReproducibilityComparator::compare(left, right);

        let (conclusion, interpretation) = match comparison.status {
            ReproducibilityComparisonStatus::Identical => (
                ReproducibilityConclusion::SameRecordedInputs,
                "Both fingerprints are identical. This establishes equality \
                 of the recorded fingerprinted inputs, not equality of \
                 execution outputs or scientific conclusions."
                    .to_string(),
            ),
            ReproducibilityComparisonStatus::Different => (
                ReproducibilityConclusion::DifferentRecordedInputs,
                "The experiments have different recorded fingerprinted \
                 inputs. The listed differences should be investigated \
                 before comparing their results."
                    .to_string(),
            ),
            ReproducibilityComparisonStatus::InconsistentMetadata => (
                ReproducibilityConclusion::InconsistentFingerprintMetadata,
                "The fingerprint commitments match but recorded metadata \
                 differs. At least one record may be corrupted or \
                 inconsistent with its original fingerprint input."
                    .to_string(),
            ),
        };

        Ok(ReproducibilityReport {
            schema_version: Self::CURRENT_VERSION,
            left_experiment_id: left.experiment_id.clone(),
            right_experiment_id: right.experiment_id.clone(),
            left_fingerprint: comparison.left_fingerprint,
            right_fingerprint: comparison.right_fingerprint,
            conclusion,
            differences: comparison.differences,
            generated_at_unix,
            execution_equivalence_proven: false,
            interpretation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::reproducibility_fingerprint::{
        ReproducibilityFingerprint,
        ReproducibilityFingerprintInput,
    };

    fn input() -> ReproducibilityFingerprintInput {
        ReproducibilityFingerprintInput {
            experiment_id: "experiment-001".to_string(),
            configuration: br#"{"epochs":10,"learning_rate":0.001}"#
                .to_vec(),
            dataset_digest: [1u8; 32],
            source_revision: "revision-001".to_string(),
            dependency_lock_digest: [2u8; 32],
            environment_digest: [3u8; 32],
            random_seed: 42,
            additional_components: Vec::new(),
        }
    }

    fn fingerprint(
        input: &ReproducibilityFingerprintInput,
    ) -> ReproducibilityFingerprint {
        ReproducibilityFingerprint::generate(input)
            .expect("fingerprint generation")
    }

    #[test]
    fn generates_identical_input_report() {
        let left = fingerprint(&input());
        let right = fingerprint(&input());

        let report = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            1_800_000_000,
        )
        .expect("report generation");

        assert_eq!(
            report.conclusion,
            ReproducibilityConclusion::SameRecordedInputs
        );
        assert!(report.differences.is_empty());
        assert!(!report.execution_equivalence_proven);
    }

    #[test]
    fn generates_different_input_report() {
        let left_input = input();

        let mut right_input = input();
        right_input.random_seed = 99;

        let left = fingerprint(&left_input);
        let right = fingerprint(&right_input);

        let report = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            1_800_000_000,
        )
        .expect("report generation");

        assert_eq!(
            report.conclusion,
            ReproducibilityConclusion::DifferentRecordedInputs
        );
        assert!(report.differences.contains(
            &ReproducibilityDifference::RandomSeed
        ));
    }

    #[test]
    fn rejects_zero_generation_timestamp() {
        let left = fingerprint(&input());
        let right = fingerprint(&input());

        let result = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            0,
        );

        assert_eq!(
            result.unwrap_err(),
            ReproducibilityReportError::InvalidTimestamp
        );
    }

    #[test]
    fn records_both_fingerprint_identifiers() {
        let left = fingerprint(&input());

        let mut right_input = input();
        right_input.experiment_id = "experiment-002".to_string();

        let right = fingerprint(&right_input);

        let report = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            1_800_000_000,
        )
        .expect("report generation");

        assert_eq!(report.left_experiment_id, "experiment-001");
        assert_eq!(report.right_experiment_id, "experiment-002");
        assert_ne!(report.left_fingerprint, report.right_fingerprint);
    }

    #[test]
    fn report_schema_version_is_current() {
        let left = fingerprint(&input());
        let right = fingerprint(&input());

        let report = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            1_800_000_000,
        )
        .expect("report generation");

        assert_eq!(
            report.schema_version,
            ReproducibilityReportGenerator::CURRENT_VERSION
        );
    }

    #[test]
    fn identical_inputs_do_not_claim_execution_equivalence() {
        let left = fingerprint(&input());
        let right = fingerprint(&input());

        let report = ReproducibilityReportGenerator::generate(
            &left,
            &right,
            1_800_000_000,
        )
        .expect("report generation");

        assert!(!report.execution_equivalence_proven);
        assert!(report.interpretation.contains("not equality"));
    }
}
