//! Configuration-aware verification pipeline.

use crate::{
    PipelineConfig,
    PipelineConfigError,
    PipelineError,
    ReliabilityDimension,
    ReliabilityReport,
    VerificationPipeline,
    VerificationResult,
    VerificationStatus,
};

/// Errors produced by a configured verification pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfiguredPipelineError {
    /// The configuration is invalid.
    InvalidConfiguration(PipelineConfigError),

    /// The underlying pipeline rejected a result.
    Pipeline(PipelineError),

    /// The submitted dimension is disabled.
    DisabledDimension(ReliabilityDimension),

    /// The configured maximum result count has been reached.
    MaximumResultsReached,

    /// Submission stopped after a failed verification.
    HaltedAfterFailure,
}

/// A verification pipeline governed by [`PipelineConfig`].
#[derive(Debug, Clone)]
pub struct ConfiguredVerificationPipeline {
    pipeline: VerificationPipeline,
    config: PipelineConfig,
    halted: bool,
}

impl ConfiguredVerificationPipeline {
    /// Creates a configured pipeline.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration is invalid.
    pub fn new(
        experiment_id: impl Into<String>,
        config: PipelineConfig,
    ) -> Result<Self, ConfiguredPipelineError> {
        config
            .validate()
            .map_err(ConfiguredPipelineError::InvalidConfiguration)?;

        let pipeline = VerificationPipeline::new(experiment_id)
            .map_err(ConfiguredPipelineError::Pipeline)?;

        Ok(Self {
            pipeline,
            config,
            halted: false,
        })
    }

    /// Adds a result while enforcing pipeline configuration.
    ///
    /// A failed result is accepted before fail-fast mode halts
    /// subsequent submissions.
    ///
    /// # Errors
    ///
    /// Returns an error if the pipeline is halted, the dimension
    /// is disabled, or the result limit has been reached.
    pub fn add_result(
        &mut self,
        result: VerificationResult,
    ) -> Result<(), ConfiguredPipelineError> {
        if self.halted {
            return Err(ConfiguredPipelineError::HaltedAfterFailure);
        }

        let dimension = result.dimension;

        if !self.config.is_dimension_enabled(dimension) {
            return Err(
                ConfiguredPipelineError::DisabledDimension(dimension)
            );
        }

        if self.pipeline.result_count() >= self.config.max_results {
            return Err(ConfiguredPipelineError::MaximumResultsReached);
        }

        let failed = result.status == VerificationStatus::Failed;

        self.pipeline
            .add_result(result)
            .map_err(ConfiguredPipelineError::Pipeline)?;

        if self.config.fail_fast && failed {
            self.halted = true;
        }

        Ok(())
    }

    /// Returns the number of accepted results.
    #[must_use]
    pub fn result_count(&self) -> usize {
        self.pipeline.result_count()
    }

    /// Returns whether fail-fast mode has halted submissions.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted
    }

    /// Returns the active pipeline configuration.
    #[must_use]
    pub fn config(&self) -> &PipelineConfig {
        &self.config
    }

    /// Builds the final reliability report.
    ///
    /// # Errors
    ///
    /// Returns an error if report construction or validation fails.
    pub fn build(
        self,
    ) -> Result<ReliabilityReport, ConfiguredPipelineError> {
        self.pipeline
            .build()
            .map_err(ConfiguredPipelineError::Pipeline)
    }
}
