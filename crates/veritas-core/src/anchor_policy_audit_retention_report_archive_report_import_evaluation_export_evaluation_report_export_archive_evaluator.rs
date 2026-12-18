#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of registered evaluation-report export archive stores.

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_registry::{
    RetentionArchiveExportEvaluationReportExportArchiveRegistry,
};

/// Current archive evaluation report format version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one registered archive store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportArchiveStoreEvaluation {
    registry_name: String,
    revision: u64,
    archive_count: usize,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveExportEvaluationReportArchiveStoreEvaluation {
    /// Creates a store evaluation result.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        archive_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveEvaluationError> {
        let registry_name = registry_name.into();

        if registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::EmptyRegistryName,
            );
        }

        if revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::InvalidRevision,
            );
        }

        if valid && error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::InconsistentResult,
            );
        }

        if !valid && error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::MissingError,
            );
        }

        Ok(Self {
            registry_name,
            revision,
            archive_count,
            valid,
            error,
        })
    }

    /// Returns the registry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the store revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of archives.
    pub fn archive_count(&self) -> usize {
        self.archive_count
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
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::EmptyRegistryName,
            );
        }

        if self.revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::InvalidRevision,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate evaluation report for archive stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportArchiveEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_archives: usize,
    store_evaluations: Vec<RetentionArchiveExportEvaluationReportArchiveStoreEvaluation>,
}

impl RetentionArchiveExportEvaluationReportArchiveEvaluationReport {
    /// Returns the report version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the evaluation timestamp.
    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    /// Returns the total number of stores.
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

    /// Returns the total number of archives.
    pub fn total_archives(&self) -> usize {
        self.total_archives
    }

    /// Returns all individual store evaluations.
    pub fn store_evaluations(
        &self,
    ) -> &[RetentionArchiveExportEvaluationReportArchiveStoreEvaluation] {
        &self.store_evaluations
    }

    /// Returns whether every evaluated store is valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_stores == 0
    }

    /// Validates aggregate counts and individual results.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveEvaluationError> {
        if self.version
            != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_EVALUATION_VERSION
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_stores != self.store_evaluations.len() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::CountMismatch,
            );
        }

        let mut valid_stores = 0usize;
        let mut invalid_stores = 0usize;
        let mut total_archives = 0usize;

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid_stores += 1;
            } else {
                invalid_stores += 1;
            }

            total_archives = total_archives
                .checked_add(evaluation.archive_count())
                .ok_or(
                    RetentionArchiveExportEvaluationReportArchiveEvaluationError::CountOverflow,
                )?;
        }

        if valid_stores != self.valid_stores
            || invalid_stores != self.invalid_stores
            || total_archives != self.total_archives
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveEvaluationError::CountMismatch,
            );
        }

        Ok(())
    }
}

/// Evaluates registered evaluation-report export archive stores.
pub struct RetentionArchiveExportEvaluationReportArchiveEvaluator;

impl RetentionArchiveExportEvaluationReportArchiveEvaluator {
    /// Evaluates every store in a registry.
    pub fn evaluate(
        registry: &RetentionArchiveExportEvaluationReportExportArchiveRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveExportEvaluationReportArchiveEvaluationReport,
        RetentionArchiveExportEvaluationReportArchiveEvaluationError,
    > {
        registry.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveEvaluationError::InvalidRegistry(
                error.to_string(),
            )
        })?;

        let mut store_evaluations = Vec::with_capacity(registry.len());
        let mut valid_stores = 0usize;
        let mut invalid_stores = 0usize;
        let mut total_archives = 0usize;

        for (name, entry) in registry.entries() {
            let archive_count = entry.store().len();

            total_archives = total_archives
                .checked_add(archive_count)
                .ok_or(
                    RetentionArchiveExportEvaluationReportArchiveEvaluationError::CountOverflow,
                )?;

            let validation = entry.store().validate();
            let (valid, error) = match validation {
                Ok(()) => {
                    valid_stores += 1;
                    (true, None)
                }
                Err(error) => {
                    invalid_stores += 1;
                    (false, Some(error.to_string()))
                }
            };

            store_evaluations.push(
                RetentionArchiveExportEvaluationReportArchiveStoreEvaluation::new(
                    name.clone(),
                    entry.revision(),
                    archive_count,
                    valid,
                    error,
                )?,
            );
        }

        let report =
            RetentionArchiveExportEvaluationReportArchiveEvaluationReport {
                version:
                    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_EVALUATION_VERSION,
                evaluated_at_unix_ms,
                total_stores: store_evaluations.len(),
                valid_stores,
                invalid_stores,
                total_archives,
                store_evaluations,
            };

        report.validate()?;
        Ok(report)
    }
}

/// Errors produced by archive evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveEvaluationError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyRegistryName,

    /// A store revision is zero.
    #[error("store revision must be greater than zero")]
    InvalidRevision,

    /// A result has contradictory validity metadata.
    #[error("evaluation result contains inconsistent validity metadata")]
    InconsistentResult,

    /// An invalid result has no explanatory error.
    #[error("invalid evaluation result must contain an error")]
    MissingError,

    /// Aggregate counts do not match individual evaluations.
    #[error("evaluation report counts do not match its entries")]
    CountMismatch,

    /// An aggregate count overflowed.
    #[error("evaluation report count overflow")]
    CountOverflow,

    /// The report format version is unsupported.
    #[error("unsupported evaluation report version: {0}")]
    UnsupportedVersion(u32),

    /// The supplied registry is invalid.
    #[error("invalid archive registry: {0}")]
    InvalidRegistry(String),
}
