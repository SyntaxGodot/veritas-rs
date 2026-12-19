#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of registered archive interchange evaluation export stores.

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry,
};

/// Current registry evaluation report version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one registered export store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationExportStoreEvaluation {
    registry_name: String,
    revision: u64,
    export_count: usize,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveExportEvaluationExportStoreEvaluation {
    /// Creates a validated store evaluation.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        export_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveExportEvaluationExportRegistryEvaluationError> {
        let registry_name = registry_name.into();

        if registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::EmptyRegistryName,
            );
        }

        if revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::InvalidRevision,
            );
        }

        if valid && error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::InconsistentResult,
            );
        }

        if !valid && error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::MissingError,
            );
        }

        Ok(Self {
            registry_name,
            revision,
            export_count,
            valid,
            error,
        })
    }

    /// Returns the registry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the registry revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of exports.
    pub fn export_count(&self) -> usize {
        self.export_count
    }

    /// Returns whether the store is valid.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the validation error, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates the evaluation result.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationExportRegistryEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::EmptyRegistryName,
            );
        }

        if self.revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::InvalidRevision,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate report for registered export store evaluations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_exports: usize,
    store_evaluations: Vec<RetentionArchiveExportEvaluationExportStoreEvaluation>,
}

impl RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
    /// Returns the report version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the evaluation timestamp.
    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    /// Returns the number of evaluated stores.
    pub fn total_stores(&self) -> usize {
        self.total_stores
    }

    /// Returns the number of valid stores.
    pub fn valid_stores(&self) -> usize {
        self.valid_stores
    }

    /// Returns the number of invalid stores.
    pub fn invalid_stores(&self) -> usize {
        self.invalid_stores
    }

    /// Returns the total number of exports.
    pub fn total_exports(&self) -> usize {
        self.total_exports
    }

    /// Returns individual store evaluations.
    pub fn store_evaluations(
        &self,
    ) -> &[RetentionArchiveExportEvaluationExportStoreEvaluation] {
        &self.store_evaluations
    }

    /// Returns whether all stores are valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_stores == 0
    }

    /// Validates aggregate counts and individual evaluations.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationExportRegistryEvaluationError> {
        if self.version != RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_stores != self.store_evaluations.len() {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::CountMismatch,
            );
        }

        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut exports = 0usize;

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid += 1;
            } else {
                invalid += 1;
            }

            exports = exports
                .checked_add(evaluation.export_count())
                .ok_or(
                    RetentionArchiveExportEvaluationExportRegistryEvaluationError::CountOverflow,
                )?;
        }

        if valid != self.valid_stores
            || invalid != self.invalid_stores
            || exports != self.total_exports
        {
            return Err(
                RetentionArchiveExportEvaluationExportRegistryEvaluationError::CountMismatch,
            );
        }

        Ok(())
    }
}

/// Evaluates registered export stores.
pub struct RetentionArchiveExportEvaluationExportRegistryEvaluator;

impl RetentionArchiveExportEvaluationExportRegistryEvaluator {
    /// Evaluates every store in the supplied registry.
    pub fn evaluate(
        registry: &RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationExportRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveExportEvaluationExportRegistryEvaluationReport,
        RetentionArchiveExportEvaluationExportRegistryEvaluationError,
    > {
        registry.validate().map_err(|error| {
            RetentionArchiveExportEvaluationExportRegistryEvaluationError::InvalidRegistry(
                error.to_string(),
            )
        })?;

        let mut evaluations = Vec::with_capacity(registry.len());
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut total_exports = 0usize;

        for (name, entry) in registry.entries() {
            let store = entry.store();
            let export_count = store.len();

            total_exports = total_exports
                .checked_add(export_count)
                .ok_or(
                    RetentionArchiveExportEvaluationExportRegistryEvaluationError::CountOverflow,
                )?;

            let result = store.validate();

            let (is_valid, error) = match result {
                Ok(()) => {
                    valid += 1;
                    (true, None)
                }
                Err(error) => {
                    invalid += 1;
                    (false, Some(error.to_string()))
                }
            };

            evaluations.push(
                RetentionArchiveExportEvaluationExportStoreEvaluation::new(
                    name.clone(),
                    entry.revision(),
                    export_count,
                    is_valid,
                    error,
                )?,
            );
        }

        let report = RetentionArchiveExportEvaluationExportRegistryEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_EXPORT_REGISTRY_EVALUATION_VERSION,
            evaluated_at_unix_ms,
            total_stores: evaluations.len(),
            valid_stores: valid,
            invalid_stores: invalid,
            total_exports,
            store_evaluations: evaluations,
        };

        report.validate()?;
        Ok(report)
    }
}

/// Errors produced by export registry evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationExportRegistryEvaluationError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyRegistryName,

    /// A registry revision is zero.
    #[error("registry revision must be greater than zero")]
    InvalidRevision,

    /// An evaluation result is inconsistent.
    #[error("evaluation result contains inconsistent metadata")]
    InconsistentResult,

    /// An invalid result has no error message.
    #[error("invalid evaluation must contain an error")]
    MissingError,

    /// Aggregate counts do not match.
    #[error("evaluation report counts do not match")]
    CountMismatch,

    /// An aggregate count overflowed.
    #[error("evaluation count overflow")]
    CountOverflow,

    /// The report version is unsupported.
    #[error("unsupported evaluation version: {0}")]
    UnsupportedVersion(u32),

    /// The supplied registry is invalid.
    #[error("invalid export registry: {0}")]
    InvalidRegistry(String),
}
