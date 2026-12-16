use serde::{Deserialize, Serialize};

use crate::reproducibility_fingerprint::ReproducibilityFingerprint;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReproducibilityDifference {
    SchemaVersion,
    ExperimentId,
    Fingerprint,
    Configuration,
    Dataset,
    SourceRevision,
    DependencyLock,
    Environment,
    RandomSeed,
    ComponentCount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReproducibilityComparisonStatus {
    Identical,
    Different,
    InconsistentMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproducibilityComparisonReport {
    pub status: ReproducibilityComparisonStatus,
    pub differences: Vec<ReproducibilityDifference>,
    pub left_fingerprint: String,
    pub right_fingerprint: String,
}

impl ReproducibilityComparisonReport {
    pub fn is_identical(&self) -> bool {
        self.status == ReproducibilityComparisonStatus::Identical
    }

    pub fn has_difference(
        &self,
        difference: ReproducibilityDifference,
    ) -> bool {
        self.differences.contains(&difference)
    }

    pub fn difference_count(&self) -> usize {
        self.differences.len()
    }
}

pub struct ReproducibilityComparator;

impl ReproducibilityComparator {
    pub fn compare(
        left: &ReproducibilityFingerprint,
        right: &ReproducibilityFingerprint,
    ) -> ReproducibilityComparisonReport {
        let mut differences = Vec::new();

        if left.schema_version != right.schema_version {
            differences.push(ReproducibilityDifference::SchemaVersion);
        }

        if left.experiment_id != right.experiment_id {
            differences.push(ReproducibilityDifference::ExperimentId);
        }

        if left.configuration_digest != right.configuration_digest {
            differences.push(ReproducibilityDifference::Configuration);
        }

        if left.dataset_digest != right.dataset_digest {
            differences.push(ReproducibilityDifference::Dataset);
        }

        if left.source_revision != right.source_revision {
            differences.push(ReproducibilityDifference::SourceRevision);
        }

        if left.dependency_lock_digest != right.dependency_lock_digest {
            differences.push(ReproducibilityDifference::DependencyLock);
        }

        if left.environment_digest != right.environment_digest {
            differences.push(ReproducibilityDifference::Environment);
        }

        if left.random_seed != right.random_seed {
            differences.push(ReproducibilityDifference::RandomSeed);
        }

        if left.component_count != right.component_count {
            differences.push(ReproducibilityDifference::ComponentCount);
        }

        let fingerprint_equal = left.fingerprint == right.fingerprint;

        if !fingerprint_equal {
            differences.push(ReproducibilityDifference::Fingerprint);
        }

        let status = if fingerprint_equal && differences.is_empty() {
            ReproducibilityComparisonStatus::Identical
        } else if fingerprint_equal {
            ReproducibilityComparisonStatus::InconsistentMetadata
        } else {
            ReproducibilityComparisonStatus::Different
        };

        ReproducibilityComparisonReport {
            status,
            differences,
            left_fingerprint: left.fingerprint_hex(),
            right_fingerprint: right.fingerprint_hex(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reproducibility_fingerprint::{
        FingerprintComponent,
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
            additional_components: vec![
                FingerprintComponent {
                    name: "model".to_string(),
                    digest: [4u8; 32],
                },
            ],
        }
    }

    fn fingerprint(
        input: &ReproducibilityFingerprintInput,
    ) -> ReproducibilityFingerprint {
        ReproducibilityFingerprint::generate(input)
            .expect("valid fingerprint")
    }

    #[test]
    fn identical_inputs_are_identical() {
        let left = fingerprint(&input());
        let right = fingerprint(&input());

        let report = ReproducibilityComparator::compare(&left, &right);

        assert_eq!(
            report.status,
            ReproducibilityComparisonStatus::Identical
        );
        assert!(report.is_identical());
        assert_eq!(report.difference_count(), 0);
    }

    #[test]
    fn detects_configuration_difference() {
        let left_input = input();

        let mut right_input = input();
        right_input.configuration = br#"{"epochs":20}"#.to_vec();

        let report = ReproducibilityComparator::compare(
            &fingerprint(&left_input),
            &fingerprint(&right_input),
        );

        assert!(report.has_difference(
            ReproducibilityDifference::Configuration
        ));
        assert!(report.has_difference(
            ReproducibilityDifference::Fingerprint
        ));
        assert_eq!(
            report.status,
            ReproducibilityComparisonStatus::Different
        );
    }

    #[test]
    fn detects_dataset_difference() {
        let left_input = input();

        let mut right_input = input();
        right_input.dataset_digest = [9u8; 32];

        let report = ReproducibilityComparator::compare(
            &fingerprint(&left_input),
            &fingerprint(&right_input),
        );

        assert!(report.has_difference(
            ReproducibilityDifference::Dataset
        ));
    }

    #[test]
    fn detects_source_revision_difference() {
        let left_input = input();

        let mut right_input = input();
        right_input.source_revision = "revision-002".to_string();

        let report = ReproducibilityComparator::compare(
            &fingerprint(&left_input),
            &fingerprint(&right_input),
        );

        assert!(report.has_difference(
            ReproducibilityDifference::SourceRevision
        ));
    }

    #[test]
    fn detects_random_seed_difference() {
        let left_input = input();

        let mut right_input = input();
        right_input.random_seed = 123;

        let report = ReproducibilityComparator::compare(
            &fingerprint(&left_input),
            &fingerprint(&right_input),
        );

        assert!(report.has_difference(
            ReproducibilityDifference::RandomSeed
        ));
    }

    #[test]
    fn detects_environment_difference() {
        let left_input = input();

        let mut right_input = input();
        right_input.environment_digest = [8u8; 32];

        let report = ReproducibilityComparator::compare(
            &fingerprint(&left_input),
            &fingerprint(&right_input),
        );

        assert!(report.has_difference(
            ReproducibilityDifference::Environment
        ));
    }

    #[test]
    fn reports_inconsistent_metadata() {
        let mut left = fingerprint(&input());
        let mut right = left.clone();

        // Simulate a corrupted or manually altered serialized record.
        right.random_seed += 1;

        let report = ReproducibilityComparator::compare(&left, &right);

        assert_eq!(
            report.status,
            ReproducibilityComparisonStatus::InconsistentMetadata
        );
        assert!(report.has_difference(
            ReproducibilityDifference::RandomSeed
        ));

        // Keep the mutation explicit: this test verifies that the
        // comparator does not silently trust inconsistent metadata.
        left.fingerprint[0] ^= 0x01;
        assert_ne!(left.fingerprint, right.fingerprint);
    }
}
