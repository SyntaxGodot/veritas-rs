#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Evaluation of imported archive-evaluation reports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_import::{
    RetentionArchiveEvaluationReportImport,
    RetentionArchiveEvaluationReportImportError,
};
use crate::anchor_policy_audit_retention_report_archive_report_import_registry::{
    RetentionArchiveEvaluationReportImportRegistry,
};

/// Current import evaluation format version.
pub const RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_VERSION: u32 = 1;

/// Result of evaluating one imported report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportImportEvaluation {
    registry_name: String,
    import_id: String,
    valid: bool,
    error: Option<String>,
}

impl RetentionArchiveReportImportEvaluation {
    /// Creates an evaluation record.
    pub fn new(
        registry_name: impl Into<String>,
        import_id: impl Into<String>,
        valid: bool,
        error: Option<String>,
    ) -> Result<Self, RetentionArchiveReportImportEvaluationError> {
        let registry_name = registry_name.into();
        let import_id = import_id.into();

        if registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyRegistryName,
            );
        }

        if import_id.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyImportId,
            );
        }

        if valid && error.is_some() {
            return Err(
                RetentionArchiveReportImportEvaluationError::InconsistentResult,
            );
        }

        if !valid && error.is_none() {
            return Err(
                RetentionArchiveReportImportEvaluationError::MissingError,
            );
        }

        Ok(Self {
            registry_name,
            import_id,
            valid,
            error,
        })
    }

    /// Returns the registry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the import identifier.
    pub fn import_id(&self) -> &str {
        &self.import_id
    }

    /// Returns whether the import is valid.
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// Returns the validation error, if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Validates this evaluation record.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationError> {
        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyRegistryName,
            );
        }

        if self.import_id.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyImportId,
            );
        }

        if self.valid && self.error.is_some() {
            return Err(
                RetentionArchiveReportImportEvaluationError::InconsistentResult,
            );
        }

        if !self.valid && self.error.is_none() {
            return Err(
                RetentionArchiveReportImportEvaluationError::MissingError,
            );
        }

        Ok(())
    }
}

/// Aggregate result of evaluating a report import registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportImportEvaluationReport {
    version: u32,
    registry_name: String,
    evaluated_at_unix_ms: u64,
    total_imports: usize,
    valid_imports: usize,
    invalid_imports: usize,
    evaluations: Vec<RetentionArchiveReportImportEvaluation>,
}

impl RetentionArchiveReportImportEvaluationReport {
    /// Returns the format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the registry name.
    pub fn registry_name(&self) -> &str {
        &self.registry_name
    }

    /// Returns the evaluation timestamp.
    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    /// Returns the number of imports evaluated.
    pub fn total_imports(&self) -> usize {
        self.total_imports
    }

    /// Returns the number of valid imports.
    pub fn valid_imports(&self) -> usize {
        self.valid_imports
    }

    /// Returns the number of invalid imports.
    pub fn invalid_imports(&self) -> usize {
        self.invalid_imports
    }

    /// Returns all individual evaluation records.
    pub fn evaluations(&self) -> &[RetentionArchiveReportImportEvaluation] {
        &self.evaluations
    }

    /// Returns whether every import passed validation.
    pub fn is_fully_valid(&self) -> bool {
        self.invalid_imports == 0
    }

    /// Validates the aggregate report.
    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportImportEvaluationError> {
        if self.version != RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_VERSION {
            return Err(
                RetentionArchiveReportImportEvaluationError::UnsupportedVersion(
                    self.version,
                ),
            );
        }

        if self.registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyRegistryName,
            );
        }

        if self.total_imports != self.evaluations.len() {
            return Err(
                RetentionArchiveReportImportEvaluationError::CountMismatch,
            );
        }

        let valid_count = self
            .evaluations
            .iter()
            .filter(|evaluation| evaluation.is_valid())
            .count();

        let invalid_count = self
            .evaluations
            .iter()
            .filter(|evaluation| !evaluation.is_valid())
            .count();

        if valid_count != self.valid_imports
            || invalid_count != self.invalid_imports
        {
            return Err(
                RetentionArchiveReportImportEvaluationError::CountMismatch,
            );
        }

        for evaluation in &self.evaluations {
            evaluation.validate()?;

            if evaluation.registry_name() != self.registry_name {
                return Err(
                    RetentionArchiveReportImportEvaluationError::RegistryMismatch,
                );
            }
        }

        Ok(())
    }
}

/// Evaluates imports held by a named registry entry.
pub struct RetentionArchiveReportImportEvaluator;

impl RetentionArchiveReportImportEvaluator {
    /// Evaluates every import in the selected registry.
    pub fn evaluate(
        registry: &RetentionArchiveEvaluationReportImportRegistry,
        registry_name: &str,
        evaluated_at_unix_ms: u64,
    ) -> Result<
        RetentionArchiveReportImportEvaluationReport,
        RetentionArchiveReportImportEvaluationError,
    > {
        if registry_name.trim().is_empty() {
            return Err(
                RetentionArchiveReportImportEvaluationError::EmptyRegistryName,
            );
        }

        let entry = registry
            .get(registry_name)
            .ok_or_else(|| {
                RetentionArchiveReportImportEvaluationError::RegistryNotFound(
                    registry_name.to_owned(),
                )
            })?;

        let mut evaluations = Vec::new();
        let mut valid_imports = 0usize;
        let mut invalid_imports = 0usize;

        for (import_id, import) in entry.store().iter() {
            let result = Self::evaluate_import(import);

            match result {
                Ok(()) => {
                    valid_imports += 1;
                    evaluations.push(
                        RetentionArchiveReportImportEvaluation::new(
                            registry_name,
                            import_id,
                            true,
                            None,
                        )?,
                    );
                }
                Err(error) => {
                    invalid_imports += 1;
                    evaluations.push(
                        RetentionArchiveReportImportEvaluation::new(
                            registry_name,
                            import_id,
                            false,
                            Some(error.to_string()),
                        )?,
                    );
                }
            }
        }

        let report = RetentionArchiveReportImportEvaluationReport {
            version: RETENTION_ARCHIVE_REPORT_IMPORT_EVALUATION_VERSION,
            registry_name: registry_name.to_owned(),
            evaluated_at_unix_ms,
            total_imports: evaluations.len(),
            valid_imports,
            invalid_imports,
            evaluations,
        };

        report.validate()?;
        Ok(report)
    }

    fn evaluate_import(
        import: &RetentionArchiveEvaluationReportImport,
    ) -> Result<(), RetentionArchiveReportImportEvaluationError> {
        import
            .validate()
            .map_err(|error| {
                RetentionArchiveReportImportEvaluationError::InvalidImport(
                    error.to_string(),
                )
            })
    }
}

/// Errors produced during report import evaluation.
#[derive(Debug, Error)]
pub enum RetentionArchiveReportImportEvaluationError {
    /// The registry name is empty.
    #[error("registry name cannot be empty")]
    EmptyRegistryName,

    /// The import identifier is empty.
    #[error("import identifier cannot be empty")]
    EmptyImportId,

    /// The requested registry does not exist.
    #[error("registry not found: {0}")]
    RegistryNotFound(String),

    /// The import failed validation.
    #[error("invalid import: {0}")]
    InvalidImport(String),

    /// The report contains inconsistent counters.
    #[error("evaluation report counters do not match its records")]
    CountMismatch,

    /// An evaluation record references a different registry.
    #[error("evaluation record registry does not match report registry")]
    RegistryMismatch,

    /// A valid record unexpectedly contains an error.
    #[error("valid evaluation record cannot contain an error")]
    InconsistentResult,

    /// An invalid record must contain an error.
    #[error("invalid evaluation record must contain an error")]
    MissingError,

    /// The report format version is unsupported.
    #[error("unsupported evaluation report version: {0}")]
    UnsupportedVersion(u32),

    /// An underlying import validation operation failed.
    #[error(transparent)]
    Import(#[from] RetentionArchiveEvaluationReportImportError),
}
