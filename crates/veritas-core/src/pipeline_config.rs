//! Configuration for the unified verification pipeline.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ReliabilityDimension;

/// Configuration errors for the verification pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineConfigError {
    /// No reliability dimensions were enabled.
    NoDimensionsEnabled,

    /// The maximum result count must be greater than zero.
    ZeroMaximumResults,
}

/// Controls which reliability checks participate in a pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineConfig {
    /// Reliability dimensions enabled for verification.
    pub enabled_dimensions: BTreeSet<ReliabilityDimension>,

    /// Stop collecting results after a failed verification.
    pub fail_fast: bool,

    /// Maximum number of results accepted by the pipeline.
    pub max_results: usize,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            enabled_dimensions: [
                ReliabilityDimension::GradientIntegrity,
                ReliabilityDimension::DataIntegrity,
                ReliabilityDimension::NumericalReliability,
                ReliabilityDimension::Reproducibility,
                ReliabilityDimension::BehavioralMonitoring,
                ReliabilityDimension::ArtifactIntegrity,
            ]
            .into_iter()
            .collect(),
            fail_fast: false,
            max_results: 6,
        }
    }
}

impl PipelineConfig {
    /// Validates the pipeline configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if no dimensions are enabled or if the
    /// maximum result count is zero.
    pub fn validate(&self) -> Result<(), PipelineConfigError> {
        if self.enabled_dimensions.is_empty() {
            return Err(PipelineConfigError::NoDimensionsEnabled);
        }

        if self.max_results == 0 {
            return Err(PipelineConfigError::ZeroMaximumResults);
        }

        Ok(())
    }

    /// Returns whether a reliability dimension is enabled.
    #[must_use]
    pub fn is_dimension_enabled(
        &self,
        dimension: ReliabilityDimension,
    ) -> bool {
        self.enabled_dimensions.contains(&dimension)
    }

    /// Returns the number of enabled reliability dimensions.
    #[must_use]
    pub fn enabled_dimension_count(&self) -> usize {
        self.enabled_dimensions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configuration_is_valid() {
        assert!(PipelineConfig::default().validate().is_ok());
    }

    #[test]
    fn default_configuration_enables_six_dimensions() {
        let config = PipelineConfig::default();

        assert_eq!(config.enabled_dimension_count(), 6);
    }

    #[test]
    fn rejects_empty_dimension_set() {
        let config = PipelineConfig {
            enabled_dimensions: BTreeSet::new(),
            ..PipelineConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(PipelineConfigError::NoDimensionsEnabled)
        );
    }

    #[test]
    fn rejects_zero_maximum_results() {
        let config = PipelineConfig {
            max_results: 0,
            ..PipelineConfig::default()
        };

        assert_eq!(
            config.validate(),
            Err(PipelineConfigError::ZeroMaximumResults)
        );
    }

    #[test]
    fn detects_enabled_dimension() {
        let config = PipelineConfig::default();

        assert!(config.is_dimension_enabled(
            ReliabilityDimension::GradientIntegrity
        ));
    }

    #[test]
    fn supports_disabling_fail_fast() {
        let config = PipelineConfig::default();

        assert!(!config.fail_fast);
    }
}
