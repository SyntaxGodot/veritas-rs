use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_evaluator::{
    RetentionArchiveCollectionEvaluation,
    RetentionArchiveEvaluationError,
};

const REPORT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveEvaluationReport {
    version: u32,
    generated_at_unix_ms: u64,
    evaluations: Vec<RetentionArchiveCollectionEvaluation>,
    collection_count: usize,
    archive_count: usize,
    valid_archive_count: usize,
    invalid_archive_count: usize,
    integrity_hash: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveEvaluationReportError {
    #[error("invalid report timestamp")]
    InvalidTimestamp,

    #[error("duplicate collection evaluation: {0}")]
    DuplicateCollection(String),

    #[error("evaluation validation failed: {0}")]
    InvalidEvaluation(String),

    #[error("report integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization error: {0}")]
    Serialization(String),
}

impl RetentionArchiveEvaluationReport {
    pub fn create(
        evaluations: Vec<RetentionArchiveCollectionEvaluation>,
        generated_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveEvaluationReportError> {
        if generated_at_unix_ms == 0 {
            return Err(
                RetentionArchiveEvaluationReportError::InvalidTimestamp,
            );
        }

        let mut names = std::collections::BTreeSet::new();

        let mut archive_count = 0usize;
        let mut valid_archive_count = 0usize;
        let mut invalid_archive_count = 0usize;

        for evaluation in &evaluations {
            evaluation
                .validate()
                .map_err(|error: RetentionArchiveEvaluationError| {
                    RetentionArchiveEvaluationReportError::InvalidEvaluation(
                        error.to_string(),
                    )
                })?;

            if !names.insert(evaluation.collection_name().to_owned()) {
                return Err(
                    RetentionArchiveEvaluationReportError::DuplicateCollection(
                        evaluation.collection_name().to_owned(),
                    ),
                );
            }

            archive_count = archive_count
                .checked_add(evaluation.archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;

            valid_archive_count = valid_archive_count
                .checked_add(evaluation.valid_archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;

            invalid_archive_count = invalid_archive_count
                .checked_add(evaluation.invalid_archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;
        }

        let collection_count = evaluations.len();

        let integrity_hash = Self::calculate_hash(
            REPORT_VERSION,
            generated_at_unix_ms,
            &evaluations,
            collection_count,
            archive_count,
            valid_archive_count,
            invalid_archive_count,
        )?;

        let report = Self {
            version: REPORT_VERSION,
            generated_at_unix_ms,
            evaluations,
            collection_count,
            archive_count,
            valid_archive_count,
            invalid_archive_count,
            integrity_hash,
        };

        report.validate()?;
        Ok(report)
    }

    fn calculate_hash(
        version: u32,
        generated_at_unix_ms: u64,
        evaluations: &[RetentionArchiveCollectionEvaluation],
        collection_count: usize,
        archive_count: usize,
        valid_archive_count: usize,
        invalid_archive_count: usize,
    ) -> Result<String, RetentionArchiveEvaluationReportError> {
        let payload = serde_json::to_vec(&(
            version,
            generated_at_unix_ms,
            evaluations,
            collection_count,
            archive_count,
            valid_archive_count,
            invalid_archive_count,
        ))
        .map_err(|error| {
            RetentionArchiveEvaluationReportError::Serialization(
                error.to_string(),
            )
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveEvaluationReportError> {
        if self.version != REPORT_VERSION
            || self.generated_at_unix_ms == 0
            || self.collection_count != self.evaluations.len()
            || self.integrity_hash.len() != 64
        {
            return Err(
                RetentionArchiveEvaluationReportError::IntegrityMismatch,
            );
        }

        let mut names = std::collections::BTreeSet::new();
        let mut archive_count = 0usize;
        let mut valid_archive_count = 0usize;
        let mut invalid_archive_count = 0usize;

        for evaluation in &self.evaluations {
            evaluation
                .validate()
                .map_err(|error| {
                    RetentionArchiveEvaluationReportError::InvalidEvaluation(
                        error.to_string(),
                    )
                })?;

            if !names.insert(evaluation.collection_name()) {
                return Err(
                    RetentionArchiveEvaluationReportError::DuplicateCollection(
                        evaluation.collection_name().to_owned(),
                    ),
                );
            }

            archive_count = archive_count
                .checked_add(evaluation.archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;

            valid_archive_count = valid_archive_count
                .checked_add(evaluation.valid_archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;

            invalid_archive_count = invalid_archive_count
                .checked_add(evaluation.invalid_archive_count())
                .ok_or(
                    RetentionArchiveEvaluationReportError::IntegrityMismatch,
                )?;
        }

        if archive_count != self.archive_count
            || valid_archive_count != self.valid_archive_count
            || invalid_archive_count != self.invalid_archive_count
        {
            return Err(
                RetentionArchiveEvaluationReportError::IntegrityMismatch,
            );
        }

        let expected_hash = Self::calculate_hash(
            self.version,
            self.generated_at_unix_ms,
            &self.evaluations,
            self.collection_count,
            self.archive_count,
            self.valid_archive_count,
            self.invalid_archive_count,
        )?;

        if expected_hash != self.integrity_hash {
            return Err(
                RetentionArchiveEvaluationReportError::IntegrityMismatch,
            );
        }

        Ok(())
    }

    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveEvaluationReportError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveEvaluationReportError::Serialization(
                error.to_string(),
            )
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveEvaluationReportError> {
        let report: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionArchiveEvaluationReportError::Serialization(
                    error.to_string(),
                )
            })?;

        report.validate()?;
        Ok(report)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn generated_at_unix_ms(&self) -> u64 {
        self.generated_at_unix_ms
    }

    pub fn evaluations(&self) -> &[RetentionArchiveCollectionEvaluation] {
        &self.evaluations
    }

    pub fn collection_count(&self) -> usize {
        self.collection_count
    }

    pub fn archive_count(&self) -> usize {
        self.archive_count
    }

    pub fn valid_archive_count(&self) -> usize {
        self.valid_archive_count
    }

    pub fn invalid_archive_count(&self) -> usize {
        self.invalid_archive_count
    }

    pub fn integrity_hash(&self) -> &str {
        &self.integrity_hash
    }

    pub fn is_empty(&self) -> bool {
        self.evaluations.is_empty()
    }

    pub fn all_archives_valid(&self) -> bool {
        self.invalid_archive_count == 0
    }
}
