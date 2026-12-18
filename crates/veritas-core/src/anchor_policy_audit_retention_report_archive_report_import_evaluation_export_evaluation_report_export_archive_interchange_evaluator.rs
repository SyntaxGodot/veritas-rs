#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of registered archive interchange collections.

use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_registry::{
    RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry,
};

/// Current interchange evaluation report version.
pub const RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one interchange collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation {
    collection_name: String,
    revision: u64,
    entry_count: usize,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation {
    /// Creates a collection evaluation.
    pub fn new(
        collection_name: impl Into<String>,
        revision: u64,
        entry_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError> {
        let collection_name = collection_name.into();

        if collection_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::EmptyCollectionName,
            );
        }

        if revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InvalidRevision,
            );
        }

        if valid && error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InconsistentResult,
            );
        }

        if !valid && error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::MissingError,
            );
        }

        Ok(Self {
            collection_name,
            revision,
            entry_count,
            valid,
            error,
        })
    }

    /// Returns the collection name.
    pub fn collection_name(&self) -> &str {
        &self.collection_name
    }

    /// Returns the collection revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of entries.
    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Returns whether the collection is valid.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the validation error, if present.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates this collection evaluation.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError> {
        if self.collection_name.trim().is_empty() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::EmptyCollectionName,
            );
        }

        if self.revision == 0 {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InvalidRevision,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.is_none() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate evaluation report for interchange collections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_collections: usize,
    valid_collections: usize,
    invalid_collections: usize,
    total_entries: usize,
    collection_evaluations:
        Vec<RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation>,
}

impl RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
    /// Returns the report version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the evaluation timestamp.
    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    /// Returns the number of collections.
    pub fn total_collections(&self) -> usize {
        self.total_collections
    }

    /// Returns the number of valid collections.
    pub fn valid_collections(&self) -> usize {
        self.valid_collections
    }

    /// Returns the number of invalid collections.
    pub fn invalid_collections(&self) -> usize {
        self.invalid_collections
    }

    /// Returns the total number of interchange entries.
    pub fn total_entries(&self) -> usize {
        self.total_entries
    }

    /// Returns individual collection evaluations.
    pub fn collection_evaluations(
        &self,
    ) -> &[RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation] {
        &self.collection_evaluations
    }

    /// Returns whether all collections are valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_collections == 0
    }

    /// Validates the aggregate report.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError> {
        if self.version
            != RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_collections != self.collection_evaluations.len() {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::CountMismatch,
            );
        }

        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut entries = 0usize;

        for evaluation in &self.collection_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid += 1;
            } else {
                invalid += 1;
            }

            entries = entries
                .checked_add(evaluation.entry_count())
                .ok_or(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::CountOverflow,
                )?;
        }

        if valid != self.valid_collections
            || invalid != self.invalid_collections
            || entries != self.total_entries
        {
            return Err(
                RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::CountMismatch,
            );
        }

        Ok(())
    }
}

/// Evaluates registered archive interchange collections.
pub struct RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluator;

impl RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluator {
    /// Evaluates every collection in a registry.
    pub fn evaluate(
        registry: &RetentionArchiveExportEvaluationReportArchiveInterchangeRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport,
        RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError,
    > {
        registry.validate().map_err(|error| {
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::InvalidRegistry(
                error.to_string(),
            )
        })?;

        let mut evaluations = Vec::with_capacity(registry.len());
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut total_entries = 0usize;

        for (name, collection) in registry.iter() {
            let entry_count = collection.len();

            total_entries = total_entries
                .checked_add(entry_count)
                .ok_or(
                    RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError::CountOverflow,
                )?;

            let result = collection.iter().try_for_each(|(_, interchange)| {
                interchange.validate().map_err(|error| error.to_string())
            });

            let (is_valid, error) = match result {
                Ok(()) => {
                    valid += 1;
                    (true, None)
                }
                Err(error) => {
                    invalid += 1;
                    (false, Some(error))
                }
            };

            evaluations.push(
                RetentionArchiveExportEvaluationReportArchiveInterchangeCollectionEvaluation::new(
                    name.clone(),
                    collection.revision(),
                    entry_count,
                    is_valid,
                    error,
                )?,
            );
        }

        let report =
            RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationReport {
                version:
                    RETENTION_ARCHIVE_EXPORT_EVALUATION_REPORT_ARCHIVE_INTERCHANGE_EVALUATION_VERSION,
                evaluated_at_unix_ms,
                total_collections: evaluations.len(),
                valid_collections: valid,
                invalid_collections: invalid,
                total_entries,
                collection_evaluations: evaluations,
            };

        report.validate()?;
        Ok(report)
    }
}

/// Errors produced by interchange collection evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveExportEvaluationReportArchiveInterchangeEvaluationError {
    /// A collection name is empty.
    #[error("collection name cannot be empty")]
    EmptyCollectionName,

    /// A collection revision is zero.
    #[error("collection revision must be greater than zero")]
    InvalidRevision,

    /// Evaluation metadata is inconsistent.
    #[error("evaluation result contains inconsistent metadata")]
    InconsistentResult,

    /// An invalid evaluation has no explanation.
    #[error("invalid evaluation must contain an error")]
    MissingError,

    /// Aggregate counts do not match their entries.
    #[error("evaluation report counts do not match")]
    CountMismatch,

    /// An aggregate count overflowed.
    #[error("evaluation count overflow")]
    CountOverflow,

    /// The report version is unsupported.
    #[error("unsupported evaluation version: {0}")]
    UnsupportedVersion(u32),

    /// The supplied registry is invalid.
    #[error("invalid interchange registry: {0}")]
    InvalidRegistry(String),
}
