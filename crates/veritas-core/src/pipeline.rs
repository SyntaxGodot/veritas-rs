//! Unified aggregation pipeline for VERITAS-RS verification results.
//!
//! This module collects results produced by individual verification
//! components. It does not execute model-specific checks itself.

use std::collections::BTreeSet;

use crate::{
    ReliabilityDimension,
    ReliabilityReport,
    VerificationResult,
    VerificationStatus,
};

/// Errors produced while building a unified verification report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    /// The supplied experiment identifier is empty.
    EmptyExperimentId,

    /// A reliability dimension was submitted more than once.
    DuplicateDimension(ReliabilityDimension),

    /// The report could not be validated.
    InvalidReport(String),
}

/// Coordinates the aggregation of verification results.
#[derive(Debug, Clone)]
pub struct VerificationPipeline {
    experiment_id: String,
    results: Vec<VerificationResult>,
    dimensions: BTreeSet<ReliabilityDimension>,
}

impl VerificationPipeline {
    /// Creates a pipeline for an experiment.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineError::EmptyExperimentId`] when the identifier
    /// is empty or contains only whitespace.
    pub fn new(
        experiment_id: impl Into<String>,
    ) -> Result<Self, PipelineError> {
        let experiment_id = experiment_id.into();

        if experiment_id.trim().is_empty() {
            return Err(PipelineError::EmptyExperimentId);
        }

        Ok(Self {
            experiment_id,
            results: Vec::new(),
            dimensions: BTreeSet::new(),
        })
    }

    /// Adds a verification result.
    ///
    /// Each reliability dimension may be submitted only once.
    ///
    /// # Errors
    ///
    /// Returns [`PipelineError::DuplicateDimension`] if the dimension
    /// has already been submitted.
    pub fn add_result(
        &mut self,
        result: VerificationResult,
    ) -> Result<(), PipelineError> {
        let dimension = result.dimension;

        if !self.dimensions.insert(dimension) {
            return Err(PipelineError::DuplicateDimension(dimension));
        }

        self.results.push(result);
        Ok(())
    }

    /// Returns the number of collected results.
    #[must_use]
    pub fn result_count(&self) -> usize {
        self.results.len()
    }

    /// Returns whether a dimension has been submitted.
    #[must_use]
    pub fn contains_dimension(
        &self,
        dimension: ReliabilityDimension,
    ) -> bool {
        self.dimensions.contains(&dimension)
    }

    /// Builds the final reliability report.
    ///
    /// # Errors
    ///
    /// Returns an error if the generated report fails validation.
    pub fn build(self) -> Result<ReliabilityReport, PipelineError> {
        let mut report = ReliabilityReport::new(self.experiment_id);

        for result in self.results {
            report.add_result(result);
        }

        report.recalculate_status();

        report
            .validate()
            .map_err(|error| PipelineError::InvalidReport(error.to_string()))?;

        Ok(report)
    }
}

/// Combines individual verification statuses into one status.
///
/// Failure takes precedence over warnings. A warning takes precedence
/// over success. An empty collection is considered inconclusive.
#[must_use]
pub fn aggregate_status(
    statuses: &[VerificationStatus],
) -> VerificationStatus {
    if statuses.is_empty() {
        return VerificationStatus::NotRun;
    }

    if statuses.iter().any(|status| {
        *status == VerificationStatus::Failed
    }) {
        return VerificationStatus::Failed;
    }

    if statuses.iter().any(|status| {
        *status == VerificationStatus::Warning
    }) {
        return VerificationStatus::Warning;
    }

    if statuses.iter().all(|status| {
        *status == VerificationStatus::Passed
    }) {
        return VerificationStatus::Passed;
    }

    VerificationStatus::NotRun
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_experiment_identifier() {
        assert!(VerificationPipeline::new("  ").is_err());
    }

    #[test]
    fn starts_with_no_results() {
        let pipeline = VerificationPipeline::new("experiment-001")
            .expect("valid identifier");

        assert_eq!(pipeline.result_count(), 0);
    }

    #[test]
    fn empty_status_collection_is_not_run() {
        assert_eq!(
            aggregate_status(&[]),
            VerificationStatus::NotRun
        );
    }

    #[test]
    fn failure_has_highest_precedence() {
        let statuses = [
            VerificationStatus::Passed,
            VerificationStatus::Warning,
            VerificationStatus::Failed,
        ];

        assert_eq!(
            aggregate_status(&statuses),
            VerificationStatus::Failed
        );
    }

    #[test]
    fn warning_precedes_success() {
        let statuses = [
            VerificationStatus::Passed,
            VerificationStatus::Warning,
        ];

        assert_eq!(
            aggregate_status(&statuses),
            VerificationStatus::Warning
        );
    }

    #[test]
    fn all_passed_results_produce_passed_status() {
        let statuses = [
            VerificationStatus::Passed,
            VerificationStatus::Passed,
        ];

        assert_eq!(
            aggregate_status(&statuses),
            VerificationStatus::Passed
        );
    }
}
