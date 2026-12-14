
#![forbid(unsafe_code)]
//! Configuration and validation for VERITAS-RS.

use crate::{
    ReliabilityDimension,
    VeritasError,
    VeritasResult,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Numerical tolerances used during verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NumericalConfig {
    /// Absolute numerical error tolerance.
    pub absolute_tolerance: f64,

    /// Relative numerical error tolerance.
    pub relative_tolerance: f64,

    /// Small positive constant preventing division by zero.
    pub epsilon: f64,
}

impl Default for NumericalConfig {
    fn default() -> Self {
        Self {
            absolute_tolerance: 1e-8,
            relative_tolerance: 1e-6,
            epsilon: 1e-12,
        }
    }
}

/// Execution resource limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionConfig {
    /// Maximum execution time in milliseconds.
    pub timeout_ms: u64,

    /// Maximum number of concurrent verification tasks.
    pub max_concurrency: usize,

    /// Maximum number of findings retained per operation.
    pub max_findings: usize,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            max_concurrency: 4,
            max_findings: 1_000,
        }
    }
}

/// Main VERITAS-RS verification configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationConfig {
    /// Verification dimensions enabled for this run.
    pub enabled_dimensions: BTreeSet<ReliabilityDimension>,

    /// Numerical verification settings.
    pub numerical: NumericalConfig,

    /// Execution resource limits.
    pub execution: ExecutionConfig,

    /// Whether detailed verification evidence is collected.
    pub collect_evidence: bool,

    /// Whether verification should stop after a critical failure.
    pub fail_fast: bool,
}

impl Default for VerificationConfig {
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

            numerical: NumericalConfig::default(),
            execution: ExecutionConfig::default(),
            collect_evidence: true,
            fail_fast: false,
        }
    }
}

impl VerificationConfig {
    /// Creates the default verification configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether a verification dimension is enabled.
    pub fn is_enabled(
        &self,
        dimension: ReliabilityDimension,
    ) -> bool {
        self.enabled_dimensions.contains(&dimension)
    }

    /// Enables a verification dimension.
    pub fn enable(
        &mut self,
        dimension: ReliabilityDimension,
    ) {
        self.enabled_dimensions.insert(dimension);
    }

    /// Disables a verification dimension.
    pub fn disable(
        &mut self,
        dimension: ReliabilityDimension,
    ) {
        self.enabled_dimensions.remove(&dimension);
    }

    /// Validates all configuration parameters.
    pub fn validate(&self) -> VeritasResult<()> {
        let n = &self.numerical;
        let e = &self.execution;

        if !n.absolute_tolerance.is_finite()
            || n.absolute_tolerance < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "absolute_tolerance must be finite and non-negative"
                    .into(),
            ));
        }

        if !n.relative_tolerance.is_finite()
            || n.relative_tolerance < 0.0
        {
            return Err(VeritasError::InvalidConfiguration(
                "relative_tolerance must be finite and non-negative"
                    .into(),
            ));
        }

        if !n.epsilon.is_finite() || n.epsilon <= 0.0 {
            return Err(VeritasError::InvalidConfiguration(
                "epsilon must be finite and strictly positive".into(),
            ));
        }

        if e.timeout_ms == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "timeout_ms must be greater than zero".into(),
            ));
        }

        if e.max_concurrency == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "max_concurrency must be greater than zero".into(),
            ));
        }

        if e.max_findings == 0 {
            return Err(VeritasError::InvalidConfiguration(
                "max_findings must be greater than zero".into(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configuration_is_valid() {
        assert!(VerificationConfig::default().validate().is_ok());
    }

    #[test]
    fn dimensions_can_be_enabled_and_disabled() {
        let mut config = VerificationConfig::default();

        config.disable(ReliabilityDimension::GradientIntegrity);

        assert!(!config.is_enabled(
            ReliabilityDimension::GradientIntegrity
        ));

        config.enable(ReliabilityDimension::GradientIntegrity);

        assert!(config.is_enabled(
            ReliabilityDimension::GradientIntegrity
        ));
    }

    #[test]
    fn negative_tolerance_is_rejected() {
        let mut config = VerificationConfig::default();

        config.numerical.absolute_tolerance = -1.0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn nan_tolerance_is_rejected() {
        let mut config = VerificationConfig::default();

        config.numerical.relative_tolerance = f64::NAN;

        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_epsilon_is_rejected() {
        let mut config = VerificationConfig::default();

        config.numerical.epsilon = 0.0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let mut config = VerificationConfig::default();

        config.execution.timeout_ms = 0;

        assert!(config.validate().is_err());
    }

    #[test]
    fn zero_concurrency_is_rejected() {
        let mut config = VerificationConfig::default();

        config.execution.max_concurrency = 0;

        assert!(config.validate().is_err());
    }
}
