use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::anchor_policy_audit_retention_report_archive_report_registry::{
    RetentionArchiveEvaluationReportRegistry,
    RetentionArchiveEvaluationReportRegistryError,
};

const EVALUATION_VERSION: u32 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RetentionArchiveReportCollectionEvaluationError {
    #[error("evaluation timestamp cannot be zero")]
    InvalidTimestamp,

    #[error("collection was not found: {0}")]
    CollectionNotFound(String),

    #[error("collection validation failed: {0}")]
    InvalidCollection(String),

    #[error("evaluation integrity mismatch")]
    IntegrityMismatch,

    #[error("serialization failed: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionArchiveReportCollectionEvaluation {
    version: u32,
    collection_name: String,
    collection_revision: u64,
    report_count: usize,
    evaluated_at_unix_ms: u64,
    all_reports_valid: bool,
    evaluation_hash: String,
}

impl RetentionArchiveReportCollectionEvaluation {
    pub fn evaluate(
        registry: &RetentionArchiveEvaluationReportRegistry,
        collection_name: &str,
        evaluated_at_unix_ms: u64,
    ) -> Result<Self, RetentionArchiveReportCollectionEvaluationError> {
        if evaluated_at_unix_ms == 0 {
            return Err(
                RetentionArchiveReportCollectionEvaluationError::InvalidTimestamp,
            );
        }

        let entry = registry.get(collection_name).ok_or_else(|| {
            RetentionArchiveReportCollectionEvaluationError::CollectionNotFound(
                collection_name.to_owned(),
            )
        })?;

        entry.store().validate().map_err(|error| {
            RetentionArchiveReportCollectionEvaluationError::InvalidCollection(
                error.to_string(),
            )
        })?;

        let report_count = entry.store().len();
        let all_reports_valid = true;
        let collection_revision = entry.revision();

        let evaluation_hash = Self::calculate_hash(
            EVALUATION_VERSION,
            collection_name,
            collection_revision,
            report_count,
            evaluated_at_unix_ms,
            all_reports_valid,
        )?;

        let evaluation = Self {
            version: EVALUATION_VERSION,
            collection_name: collection_name.to_owned(),
            collection_revision,
            report_count,
            evaluated_at_unix_ms,
            all_reports_valid,
            evaluation_hash,
        };

        evaluation.validate()?;
        Ok(evaluation)
    }

    fn calculate_hash(
        version: u32,
        collection_name: &str,
        collection_revision: u64,
        report_count: usize,
        evaluated_at_unix_ms: u64,
        all_reports_valid: bool,
    ) -> Result<String, RetentionArchiveReportCollectionEvaluationError> {
        let payload = serde_json::to_vec(&(
            version,
            collection_name,
            collection_revision,
            report_count,
            evaluated_at_unix_ms,
            all_reports_valid,
        ))
        .map_err(|error| {
            RetentionArchiveReportCollectionEvaluationError::Serialization(
                error.to_string(),
            )
        })?;

        Ok(blake3::hash(&payload).to_hex().to_string())
    }

    pub fn validate(
        &self,
    ) -> Result<(), RetentionArchiveReportCollectionEvaluationError> {
        if self.version != EVALUATION_VERSION
            || self.collection_name.trim().is_empty()
            || self.collection_revision == 0
            || self.evaluated_at_unix_ms == 0
            || self.evaluation_hash.len() != 64
        {
            return Err(
                RetentionArchiveReportCollectionEvaluationError::IntegrityMismatch,
            );
        }

        let expected_hash = Self::calculate_hash(
            self.version,
            &self.collection_name,
            self.collection_revision,
            self.report_count,
            self.evaluated_at_unix_ms,
            self.all_reports_valid,
        )?;

        if expected_hash != self.evaluation_hash {
            return Err(
                RetentionArchiveReportCollectionEvaluationError::IntegrityMismatch,
            );
        }

        Ok(())
    }

    pub fn to_json(
        &self,
    ) -> Result<String, RetentionArchiveReportCollectionEvaluationError> {
        self.validate()?;

        serde_json::to_string_pretty(self).map_err(|error| {
            RetentionArchiveReportCollectionEvaluationError::Serialization(
                error.to_string(),
            )
        })
    }

    pub fn from_json(
        json: &str,
    ) -> Result<Self, RetentionArchiveReportCollectionEvaluationError> {
        let evaluation: Self =
            serde_json::from_str(json).map_err(|error| {
                RetentionArchiveReportCollectionEvaluationError::Serialization(
                    error.to_string(),
                )
            })?;

        evaluation.validate()?;
        Ok(evaluation)
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn collection_name(&self) -> &str {
        &self.collection_name
    }

    pub fn collection_revision(&self) -> u64 {
        self.collection_revision
    }

    pub fn report_count(&self) -> usize {
        self.report_count
    }

    pub fn evaluated_at_unix_ms(&self) -> u64 {
        self.evaluated_at_unix_ms
    }

    pub fn all_reports_valid(&self) -> bool {
        self.all_reports_valid
    }

    pub fn evaluation_hash(&self) -> &str {
        &self.evaluation_hash
    }
}

impl From<RetentionArchiveEvaluationReportRegistryError>
    for RetentionArchiveReportCollectionEvaluationError
{
    fn from(
        error: RetentionArchiveEvaluationReportRegistryError,
    ) -> Self {
        Self::InvalidCollection(error.to_string())
    }
}
