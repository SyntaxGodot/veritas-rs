#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of registered import-evaluation report export stores.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_registry::{
    RetentionArchiveReportImportEvaluationExportRegistry,
};

/// Current evaluation report version.
pub const RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one registered export store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportImportEvaluationExportStoreEvaluation {
    registry_name: String,
    revision: u64,
    export_count: usize,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveReportImportEvaluationExportStoreEvaluation {
    /// Creates a validated store evaluation.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        export_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveReportImportEvaluationExportEvaluationError> {
        let registry_name = registry_name.into();

        if registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::EmptyRegistryName,
            );
        }

        if revision == 0 {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::InvalidRevision,
            );
        }

        if valid && error.is_some() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::InconsistentResult,
            );
        }

        if !valid && error.is_none() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::MissingError,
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

    /// Returns the number of exports in the store.
    pub fn export_count(&self) -> usize {
        self.export_count
    }

    /// Returns whether the store passed validation.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the validation error, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates this evaluation.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::EmptyRegistryName,
            );
        }

        if self.revision == 0 {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::InvalidRevision,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.is_none() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate evaluation report for an export registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportImportEvaluationExportEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_exports: usize,
    store_evaluations: Vec<RetentionArchiveReportImportEvaluationExportStoreEvaluation>,
}

impl RetentionArchiveReportImportEvaluationExportEvaluationReport {
    /// Returns the report format version.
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
    ) -> &[RetentionArchiveReportImportEvaluationExportStoreEvaluation] {
        &self.store_evaluations
    }

    /// Returns whether all registered stores are valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_stores == 0
    }

    /// Validates the report and its aggregate counters.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationExportEvaluationError> {
        if self.version
            != RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_EVALUATION_VERSION
        {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_stores != self.store_evaluations.len() {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::CountMismatch,
            );
        }

        let valid_count = self
            .store_evaluations
            .iter()
            .filter(|evaluation| evaluation.is_valid())
            .count();

        let invalid_count = self
            .store_evaluations
            .iter()
            .filter(|evaluation| !evaluation.is_valid())
            .count();

        let export_count = self
            .store_evaluations
            .iter()
            .map(|evaluation| evaluation.export_count())
            .sum::<usize>();

        if valid_count != self.valid_stores
            || invalid_count != self.invalid_stores
            || export_count != self.total_exports
        {
            return Err(
                RetentionArchiveReportImportEvaluationExportEvaluationError::CountMismatch,
            );
        }

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;
        }

        Ok(())
    }
}

/// Evaluates all stores in an export registry.
pub struct RetentionArchiveReportImportEvaluationExportEvaluator;

impl RetentionArchiveReportImportEvaluationExportEvaluator {
    /// Evaluates every registered export store.
    pub fn evaluate(
        registry: &RetentionArchiveReportImportEvaluationExportRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveReportImportEvaluationExportEvaluationReport,
        RetentionArchiveReportImportEvaluationExportEvaluationError,
    > {
        let mut evaluations = Vec::new();
        let mut valid_stores = 0usize;
        let mut invalid_stores = 0usize;
        let mut total_exports = 0usize;

        for (name, entry) in registry.entries() {
            let export_count = entry.store().len();

            total_exports = total_exports
                .checked_add(export_count)
                .ok_or(
                    RetentionArchiveReportImportEvaluationExportEvaluationError::CountOverflow,
                )?;

            match entry.store().validate() {
                Ok(()) => {
                    valid_stores += 1;
                    evaluations.push(
                        RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
                            name,
                            entry.revision(),
                            export_count,
                            true,
                            None,
                        )?,
                    );
                }
                Err(error) => {
                    invalid_stores += 1;
                    evaluations.push(
                        RetentionArchiveReportImportEvaluationExportStoreEvaluation::new(
                            name,
                            entry.revision(),
                            export_count,
                            false,
                            Some(error.to_string()),
                        )?,
                    );
                }
            }
        }

        let report =
            RetentionArchiveReportImportEvaluationExportEvaluationReport {
                version:
                    RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_EXPORT_EVALUATION_VERSION,
                evaluated_at_unix_ms,
                total_stores: evaluations.len(),
                valid_stores,
                invalid_stores,
                total_exports,
                store_evaluations: evaluations,
            };

        report.validate()?;
        Ok(report)
    }
}

/// Errors produced during export registry evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveReportImportEvaluationExportEvaluationError {
    /// A registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyRegistryName,

    /// A registry revision is invalid.
    #[error("registry revision must be greater than zero")]
    InvalidRevision,

    /// A valid evaluation unexpectedly contains an error.
    #[error("valid evaluation cannot contain an error")]
    InconsistentResult,

    /// An invalid evaluation has no error description.
    #[error("invalid evaluation must contain an error")]
    MissingError,

    /// Aggregate counters do not match evaluation records.
    #[error("evaluation report counters do not match records")]
    CountMismatch,

    /// The report format version is unsupported.
    #[error("unsupported evaluation report version: {0}")]
    UnsupportedVersion(u32),

    /// The total export count overflowed.
    #[error("total export count overflow")]
    CountOverflow,
}
