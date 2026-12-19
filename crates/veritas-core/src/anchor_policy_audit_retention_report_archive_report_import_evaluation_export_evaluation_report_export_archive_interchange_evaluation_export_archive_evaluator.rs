#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! Evaluates registered evaluation export archive stores.

use std::fmt;

use crate::anchor_policy_audit_retention_report_archive_report_import_evaluation_export_evaluation_report_export_archive_interchange_evaluation_export_archive_registry::{
    EvaluationExportArchiveRegistry,
    EvaluationExportArchiveRegistryError,
};

/// Current registry evaluation report version.
pub const EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION: u32 = 1;

/// Evaluation result for one registered archive store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationExportArchiveStoreEvaluation {
    registry_name: String,
    revision: u64,
    archive_count: usize,
    valid: bool,
    error: Option<String>,
}

impl EvaluationExportArchiveStoreEvaluation {
    /// Creates a validated store evaluation.
    pub fn new(
        registry_name: impl Into<String>,
        revision: u64,
        archive_count: usize,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, EvaluationExportArchiveRegistryEvaluationError> {
        let registry_name = registry_name.into();

        if registry_name.trim().is_empty() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::EmptyRegistryName);
        }

        if revision == 0 {
            return Err(EvaluationExportArchiveRegistryEvaluationError::InvalidRevision);
        }

        if valid && error.is_some() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::InconsistentResult);
        }

        if !valid && error.is_none() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::MissingError);
        }

        Ok(Self {
            registry_name,
            revision,
            archive_count,
            valid,
            error,
        })
    }

    /// Returns the registered store name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the registry entry revision.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the number of archives evaluated.
    pub fn archive_count(&self) -> usize {
        self.archive_count
    }

    /// Returns whether the store is valid.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the evaluation error, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates the evaluation record.
    pub fn validate(
        &self,
    ) -> Result<(), EvaluationExportArchiveRegistryEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::EmptyRegistryName);
        }

        if self.revision == 0 {
            return Err(EvaluationExportArchiveRegistryEvaluationError::InvalidRevision);
        }

        if self.valid && self.error.is_some() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::InconsistentResult);
        }

        if !self.valid && self.error.is_none() {
            return Err(EvaluationExportArchiveRegistryEvaluationError::MissingError);
        }

        Ok(())
    }
}

/// Aggregate evaluation report for an archive registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationExportArchiveRegistryEvaluationReport {
    version: u32,
    evaluated_at_unix_ms: u64,
    total_stores: usize,
    valid_stores: usize,
    invalid_stores: usize,
    total_archives: usize,
    store_evaluations: Vec<EvaluationExportArchiveStoreEvaluation>,
}

impl EvaluationExportArchiveRegistryEvaluationReport {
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

    /// Returns all store evaluation records.
    pub fn store_evaluations(&self) -> &[EvaluationExportArchiveStoreEvaluation] {
        &self.store_evaluations
    }

    /// Returns whether every registered store is valid.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_stores == 0
    }

    /// Validates report consistency.
    pub fn validate(
        &self,
    ) -> Result<(), EvaluationExportArchiveRegistryEvaluationError> {
        if self.version != EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION {
            return Err(
                EvaluationExportArchiveRegistryEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.total_stores != self.store_evaluations.len()
            || self.valid_stores.checked_add(self.invalid_stores)
                != Some(self.total_stores)
        {
            return Err(EvaluationExportArchiveRegistryEvaluationError::CountMismatch);
        }

        let mut valid_count = 0usize;
        let mut invalid_count = 0usize;

        for evaluation in &self.store_evaluations {
            evaluation.validate()?;

            if evaluation.is_valid() {
                valid_count = valid_count.checked_add(1)
                    .ok_or(EvaluationExportArchiveRegistryEvaluationError::CountOverflow)?;
            } else {
                invalid_count = invalid_count.checked_add(1)
                    .ok_or(EvaluationExportArchiveRegistryEvaluationError::CountOverflow)?;
            }
        }

        if valid_count != self.valid_stores || invalid_count != self.invalid_stores {
            return Err(EvaluationExportArchiveRegistryEvaluationError::CountMismatch);
        }

        Ok(())
    }
}

/// Evaluates an archive registry.
pub struct EvaluationExportArchiveRegistryEvaluator;

impl EvaluationExportArchiveRegistryEvaluator {
    /// Evaluates every registered store.
    pub fn evaluate(
        registry: &EvaluationExportArchiveRegistry,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        EvaluationExportArchiveRegistryEvaluationReport,
        EvaluationExportArchiveRegistryEvaluationError,
    > {
        registry.validate()?;

        let mut evaluations = Vec::new();
        let mut valid_stores = 0usize;
        let mut invalid_stores = 0usize;
        let mut total_archives = 0usize;

        for entry in registry.entries() {
            let store = entry.store();
            let archive_count = store.len();
            let validation = store.validate();

            let (valid, error) = match validation {
                Ok(()) => (true, None),
                Err(error) => (false, Some(error.to_string())),
            };

            if valid {
                valid_stores = valid_stores.checked_add(1)
                    .ok_or(EvaluationExportArchiveRegistryEvaluationError::CountOverflow)?;
            } else {
                invalid_stores = invalid_stores.checked_add(1)
                    .ok_or(EvaluationExportArchiveRegistryEvaluationError::CountOverflow)?;
            }

            total_archives = total_archives.checked_add(archive_count)
                .ok_or(EvaluationExportArchiveRegistryEvaluationError::CountOverflow)?;

            evaluations.push(EvaluationExportArchiveStoreEvaluation::new(
                entry.name(),
                entry.revision(),
                archive_count,
                valid,
                error,
            )?);
        }

        let report = EvaluationExportArchiveRegistryEvaluationReport {
            version: EVALUATION_EXPORT_ARCHIVE_REGISTRY_EVALUATION_VERSION,
            evaluated_at_unix_ms,
            total_stores: evaluations.len(),
            valid_stores,
            invalid_stores,
            total_archives,
            store_evaluations: evaluations,
        };

        report.validate()?;
        Ok(report)
    }
}

/// Errors returned by archive registry evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationExportArchiveRegistryEvaluationError {
    /// A registry entry name is empty.
    EmptyRegistryName,
    /// A registry revision is invalid.
    InvalidRevision,
    /// Evaluation validity and error metadata disagree.
    InconsistentResult,
    /// An invalid evaluation has no explanatory error.
    MissingError,
    /// The report version is unsupported.
    UnsupportedVersion(u32),
    /// Aggregate counts are inconsistent.
    CountMismatch,
    /// An aggregate count overflowed.
    CountOverflow,
    /// The underlying registry failed validation.
    InvalidRegistry(EvaluationExportArchiveRegistryError),
}

impl From<EvaluationExportArchiveRegistryError>
    for EvaluationExportArchiveRegistryEvaluationError
{
    fn from(error: EvaluationExportArchiveRegistryError) -> Self {
        Self::InvalidRegistry(error)
    }
}

impl fmt::Display for EvaluationExportArchiveRegistryEvaluationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for EvaluationExportArchiveRegistryEvaluationError {}
