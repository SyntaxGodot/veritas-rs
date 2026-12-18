#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of registered evaluation-report export stores.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_registry::{
    RetentionArchiveExportEvaluationReportExportRegistry,
};

/// Current evaluation report version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one registered export store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportStoreEvaluation {
    registry_name: String,
    revision: u64,
    export_count: usize,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveExportEvaluationReportStoreEvaluation {
    /// Creates a store evaluation.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        export_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportEvaluationError> {
        let evaluation = Self {
            registry_name: registry_name.into(),
            revision,
            export_count,
            valid,
            error,
        };

        evaluation.validate()?;
        Ok(evaluation)
    }

    /// Returns the registry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the store revision.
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

    /// Validates this evaluation result.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::EmptyRegistryName,
            );
        }

        if self.revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::InvalidRevision,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.as_deref().is_none_or(str::is_empty) {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate evaluation report for registered export stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveExportEvaluationReportEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_exports: usize,
    store_evaluations: Vec<RetentionArchiveExportEvaluationReportStoreEvaluation>,
}

impl RetentionArchiveExportEvaluationReportEvaluationReport {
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

    /// Returns all store evaluations.
    pub fn store_evaluations(
        &self,
    ) -> &[RetentionArchiveExportEvaluationReportStoreEvaluation] {
        &self.store_evaluations
    }

    /// Returns whether every evaluated store is valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_stores == 0
    }

    /// Validates report consistency.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportEvaluationError> {
        if self.version
            != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EVALUATION_VERSION
        {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_stores != self.store_evaluations.len()
            || self.valid_stores + self.invalid_stores != self.total_stores
        {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::CountMismatch,
            );
        }

        let mut valid_count = 0usize;
        let mut invalid_count = 0usize;
        let mut export_count = 0usize;

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid_count += 1;
            } else {
                invalid_count += 1;
            }

            export_count = export_count
                .checked_add(evaluation.export_count())
                .ok_or(
                    RetentionArchiveExportEvaluationReportEvaluationError::CountOverflow,
                )?;
        }

        if valid_count != self.valid_stores
            || invalid_count != self.invalid_stores
            || export_count != self.total_exports
        {
            return Err(
                RetentionArchiveExportEvaluationReportEvaluationError::CountMismatch,
            );
        }

        Ok(())
    }
}

/// Evaluates registered evaluation-report export stores.
pub struct RetentionArchiveExportEvaluationReportEvaluator;

impl RetentionArchiveExportEvaluationReportEvaluator {
    /// Evaluates all stores in a registry.
    pub fn evaluate(
        registry: &RetentionArchiveExportEvaluationReportExportRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveExportEvaluationReportEvaluationReport,
        RetentionArchiveExportEvaluationReportEvaluationError,
    > {
        registry.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportEvaluationError::InvalidRegistry(
                error.to_string(),
            )
        })?;

        let mut store_evaluations = Vec::with_capacity(registry.len());
        let mut valid_stores = 0usize;
        let mut invalid_stores = 0usize;
        let mut total_exports = 0usize;

        for (name, entry) in registry.entries() {
            let export_count = entry.store().len();

            total_exports = total_exports
                .checked_add(export_count)
                .ok_or(
                    RetentionArchiveExportEvaluationReportEvaluationError::CountOverflow,
                )?;

            let result = entry.store().validate();

            let evaluation = match result {
                Ok(()) => {
                    valid_stores += 1;
                    RetentionArchiveExportEvaluationReportStoreEvaluation::new(
                        name.clone(),
                        entry.revision(),
                        export_count,
                        true,
                        None,
                    )?
                }
                Err(error) => {
                    invalid_stores += 1;
                    RetentionArchiveExportEvaluationReportStoreEvaluation::new(
                        name.clone(),
                        entry.revision(),
                        export_count,
                        false,
                        Some(error.to_string()),
                    )?
                }
            };

            store_evaluations.push(evaluation);
        }

        let report = RetentionArchiveExportEvaluationReportEvaluationReport {
            version: RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_EVALUATION_VERSION,
            evaluated_at_unix_ms,
            total_stores: store_evaluations.len(),
            valid_stores,
            invalid_stores,
            total_exports,
            store_evaluations,
        };

        report.validate()?;
        Ok(report)
    }
}

/// Errors produced by export-store evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportEvaluationError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyRegistryName,

    /// A store revision is invalid.
    #[error("store revision must be greater than zero")]
    InvalidRevision,

    /// A result has contradictory validity and error fields.
    #[error("evaluation result has inconsistent validity and error fields")]
    InconsistentResult,

    /// An invalid result does not contain an error.
    #[error("invalid evaluation result is missing its error")]
    MissingError,

    /// Aggregate counts do not match the evaluations.
    #[error("evaluation report counts do not match its entries")]
    CountMismatch,

    /// The report version is unsupported.
    #[error("unsupported evaluation report version: {0}")]
    UnsupportedVersion(u32),

    /// An aggregate count overflowed.
    #[error("evaluation count overflow")]
    CountOverflow,

    /// Registry validation failed.
    #[error("invalid registry: {0}")]
    InvalidRegistry(String),
}
